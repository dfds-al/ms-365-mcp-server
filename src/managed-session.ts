import { Request, Response, NextFunction } from 'express';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import crypto from 'node:crypto';
import logger from './logger.js';
import { exchangeCodeForToken, refreshAccessToken } from './lib/microsoft-auth.js';
import { getCloudEndpoints } from './cloud-config.js';
import { requestContext } from './request-context.js';
import type { AppSecrets } from './secrets.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_SESSION_STORE_PATH = path.join(__dirname, '..', '.managed-session.json');

interface StoredSession {
  accessToken: string;
  refreshToken: string;
  expiresAt: number;
  scope: string;
  savedAt: number;
}

type SessionState = 'unauthenticated' | 'authenticated' | 'expired';

interface ManagedSessionOptions {
  secrets: AppSecrets;
  redirectUri: string;
  sessionStorePath?: string;
  scopes: string[];
  sharedSecret: string;
}

function ensureParentDir(filePath: string): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
}

export class ManagedSessionManager {
  private storePath: string;
  private accessToken: string | null = null;
  private refreshToken: string | null = null;
  private expiresAt: number = 0;
  private state: SessionState = 'unauthenticated';
  private refreshInterval: ReturnType<typeof setInterval> | null = null;
  private secrets: AppSecrets;
  private redirectUri: string;
  private scopes: string[];
  private pendingCodeVerifier: string | null = null;
  private pendingState: string | null = null;
  private sharedSecretBuffer: Buffer;

  constructor(options: ManagedSessionOptions) {
    this.secrets = options.secrets;
    this.redirectUri = options.redirectUri;
    this.storePath =
      options.sessionStorePath ||
      process.env.MS365_MCP_SESSION_STORE_PATH ||
      DEFAULT_SESSION_STORE_PATH;
    // offline_access is required for Microsoft to issue a refresh token
    this.scopes = options.scopes.includes('offline_access')
      ? options.scopes
      : ['offline_access', ...options.scopes];
    this.sharedSecretBuffer = Buffer.from(options.sharedSecret, 'utf8');
  }

  /**
   * Try to load an existing session from disk on startup.
   * If the access token is expired but a refresh token exists, attempts a refresh.
   * Returns true if a valid session was restored.
   */
  async loadSession(): Promise<boolean> {
    try {
      if (!fs.existsSync(this.storePath)) {
        logger.info('Managed session: no session file found');
        return false;
      }

      const raw = fs.readFileSync(this.storePath, 'utf8');
      const session: StoredSession = JSON.parse(raw);

      if (!session.accessToken || !session.refreshToken) {
        logger.warn('Managed session: session file is missing required fields');
        return false;
      }

      this.refreshToken = session.refreshToken;

      if (session.expiresAt > Date.now()) {
        // Access token is still valid
        this.accessToken = session.accessToken;
        this.expiresAt = session.expiresAt;
        this.state = 'authenticated';
        this.startRefreshLoop();
        logger.info('Managed session: restored valid session from disk');
        return true;
      }

      // Access token expired, try to refresh using the stored refresh token
      logger.info('Managed session: access token expired, attempting refresh');
      await this.performRefresh();

      if (this.state === 'authenticated') {
        this.startRefreshLoop();
        return true;
      }

      return false;
    } catch (error) {
      logger.error(`Managed session: failed to load session: ${(error as Error).message}`);
      return false;
    }
  }

  private async saveSession(): Promise<void> {
    try {
      const session: StoredSession = {
        accessToken: this.accessToken!,
        refreshToken: this.refreshToken!,
        expiresAt: this.expiresAt,
        scope: this.scopes.join(' '),
        savedAt: Date.now(),
      };

      ensureParentDir(this.storePath);
      fs.writeFileSync(this.storePath, JSON.stringify(session, null, 2), { mode: 0o600 });
      logger.info('Managed session: saved session to disk');
    } catch (error) {
      logger.error(`Managed session: failed to save session: ${(error as Error).message}`);
    }
  }


  async clearSession(): Promise<void> {
    this.stopRefreshLoop();
    this.accessToken = null;
    this.refreshToken = null;
    this.expiresAt = 0;
    this.state = 'unauthenticated';

    try {
      if (fs.existsSync(this.storePath)) {
        fs.unlinkSync(this.storePath);
        logger.info('Managed session: cleared session from disk');
      }
    } catch (error) {
      logger.error(`Managed session: failed to clear session file: ${(error as Error).message}`);
    }
  }

  getState(): SessionState {
    return this.state;
  }

  getAccessToken(): string | null {
    return this.accessToken;
  }

  getRefreshToken(): string | null {
    return this.refreshToken;
  }

  buildAuthorizationUrl(): string {
    const tenantId = this.secrets.tenantId || 'common';
    const clientId = this.secrets.clientId;
    const cloudEndpoints = getCloudEndpoints(this.secrets.cloudType);

    this.pendingCodeVerifier = crypto.randomBytes(32).toString('base64url');
    const codeChallenge = crypto
      .createHash('sha256')
      .update(this.pendingCodeVerifier)
      .digest('base64url');

    this.pendingState = crypto.randomBytes(16).toString('base64url');

    const params = new URLSearchParams({
      client_id: clientId,
      response_type: 'code',
      redirect_uri: this.redirectUri,
      scope: this.scopes.join(' '),
      state: this.pendingState!,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
      response_mode: 'query',
    });

    const url = `${cloudEndpoints.authority}/${tenantId}/oauth2/v2.0/authorize?${params.toString()}`;
    logger.info('Managed session: built authorization URL', {
      redirectUri: this.redirectUri,
      scopeCount: this.scopes.length,
    });

    return url;
  }

  /**
   * Handle the OAuth callback: exchange code for tokens, store, and start refresh loop.
   */
  async handleCallback(code: string, state: string): Promise<void> {
    // Validate CSRF state
    if (!this.pendingState || state !== this.pendingState) {
      throw new Error('Invalid state parameter — possible CSRF attack or stale login attempt');
    }

    if (!this.pendingCodeVerifier) {
      throw new Error('No pending PKCE verifier — login flow was not initiated via /setup');
    }

    const tenantId = this.secrets.tenantId || 'common';
    const clientId = this.secrets.clientId;
    const clientSecret = this.secrets.clientSecret;
    const codeVerifier = this.pendingCodeVerifier;

    // Clear pending PKCE/state
    this.pendingCodeVerifier = null;
    this.pendingState = null;

    logger.info('Managed session: exchanging authorization code for tokens');

    const result = await exchangeCodeForToken(
      code,
      this.redirectUri,
      clientId,
      clientSecret,
      tenantId,
      codeVerifier,
      this.secrets.cloudType
    );

    this.accessToken = result.access_token;
    this.refreshToken = result.refresh_token;
    this.expiresAt = Date.now() + result.expires_in * 1000;
    this.state = 'authenticated';

    await this.saveSession();
    this.startRefreshLoop();

    logger.info('Managed session: authentication complete, refresh loop started');
  }

  /**
   * Start the background token refresh loop.
   * Checks every 60 seconds; refreshes when less than 5 minutes until expiry.
   */
  startRefreshLoop(): void {
    if (this.refreshInterval) {
      return; // Already running
    }

    const REFRESH_CHECK_INTERVAL_MS = 60_000;
    const REFRESH_BEFORE_EXPIRY_MS = 5 * 60 * 1000;

    this.refreshInterval = setInterval(async () => {
      if (this.state !== 'authenticated' || !this.refreshToken) {
        return;
      }

      const timeUntilExpiry = this.expiresAt - Date.now();
      if (timeUntilExpiry < REFRESH_BEFORE_EXPIRY_MS) {
        logger.info(
          `Managed session: token expires in ${Math.round(timeUntilExpiry / 1000)}s, refreshing`
        );
        await this.performRefresh();
      }
    }, REFRESH_CHECK_INTERVAL_MS);

    logger.info('Managed session: refresh loop started (checking every 60s)');
  }

  stopRefreshLoop(): void {
    if (this.refreshInterval) {
      clearInterval(this.refreshInterval);
      this.refreshInterval = null;
      logger.info('Managed session: refresh loop stopped');
    }
  }

  /**
   * Perform a single token refresh with retry logic.
   * Retries up to 3 times with 10s/30s/60s backoff on failure.
   */
  private async performRefresh(): Promise<void> {
    const tenantId = this.secrets.tenantId || 'common';
    const clientId = this.secrets.clientId;
    const clientSecret = this.secrets.clientSecret;
    const retryDelays = [10_000, 30_000, 60_000];

    for (let attempt = 0; attempt <= retryDelays.length; attempt++) {
      try {
        if (!this.refreshToken) {
          throw new Error('No refresh token available');
        }

        const result = await refreshAccessToken(
          this.refreshToken,
          clientId,
          clientSecret,
          tenantId,
          this.secrets.cloudType
        );

        this.accessToken = result.access_token;
        // Microsoft may rotate the refresh token
        if (result.refresh_token) {
          this.refreshToken = result.refresh_token;
        }
        this.expiresAt = Date.now() + result.expires_in * 1000;
        this.state = 'authenticated';

        await this.saveSession();
        logger.info('Managed session: token refreshed successfully');
        return;
      } catch (error) {
        const message = (error as Error).message;
        if (attempt < retryDelays.length) {
          const delay = retryDelays[attempt];
          logger.warn(
            `Managed session: refresh attempt ${attempt + 1} failed (${message}), retrying in ${delay / 1000}s`
          );
          await new Promise((resolve) => setTimeout(resolve, delay));
        } else {
          logger.error(
            `Managed session: all refresh attempts failed (${message}), session expired`
          );
          this.state = 'expired';
          this.accessToken = null;
        }
      }
    }
  }

  /**
   * Express middleware that injects the managed session token into the request context.
   * Returns 503 if the session is not authenticated.
   */
  middleware(): (req: Request, res: Response, next: NextFunction) => void {
    return (req: Request, res: Response, next: NextFunction) => {
      if (!this.verifySharedSecret(req)) {
        res
          .status(401)
          .header('WWW-Authenticate', 'Bearer realm="ms-365-mcp", error="invalid_token"')
          .json({
            error: 'unauthorized',
            message: 'Missing or invalid bearer token.',
          });
        return;
      }

      if (this.state !== 'authenticated' || !this.accessToken) {
        res.status(503).json({
          error: 'managed_session_not_authenticated',
          message:
            this.state === 'expired'
              ? 'Session expired. Visit the setup URL to re-authenticate.'
              : 'Server requires authentication. Visit the setup URL to authenticate.',
          setup_url: '/setup',
        });
        return;
      }

      requestContext.run(
        {
          accessToken: this.accessToken,
          refreshToken: this.refreshToken || undefined,
        },
        () => next()
      );
    };
  }

  private verifySharedSecret(req: Request): boolean {
    const header = req.header('authorization');
    if (!header) return false;
    const match = /^Bearer\s+(.+)$/i.exec(header);
    if (!match) return false;
    const presented = Buffer.from(match[1].trim(), 'utf8');
    if (presented.length !== this.sharedSecretBuffer.length) return false;
    return crypto.timingSafeEqual(presented, this.sharedSecretBuffer);
  }
}
