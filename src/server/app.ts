import express from 'express';
import cookieParser from 'cookie-parser';
import helmet from 'helmet';
import { csrfProtection } from './middleware/auth.ts';
import adminRoutes from './routes/adminRoutes.ts';
import auditRoutes from './routes/auditRoutes.ts';
import authRoutes from './routes/authRoutes.ts';
import documentRoutes from './routes/documentRoutes.ts';

export function createApp() {
  const app = express();

  app.set('trust proxy', 1);

  // Security headers compatible with embedded preview frames and in-app PDF.js worker
  app.use(
    helmet({
      contentSecurityPolicy: false,
      frameguard: false,
      crossOriginEmbedderPolicy: false,
      crossOriginOpenerPolicy: false,
      crossOriginResourcePolicy: false,
    })
  );

  app.use(express.json({ limit: '1mb' }));
  app.use(express.urlencoded({ extended: false }));
  app.use(cookieParser());
  app.use('/api', csrfProtection);

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, service: 'trustvault-api' });
  });

  app.use('/api/auth', authRoutes);
  app.use('/api/documents', documentRoutes);
  app.use('/api/audit', auditRoutes);
  app.use('/api/admin', adminRoutes);

  // Return JSON 404 for unknown API paths
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  return app;
}
