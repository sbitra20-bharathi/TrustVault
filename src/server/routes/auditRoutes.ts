import { Router } from 'express';
import {
  listAuditLogs,
  verifyAuditLogs,
} from '../controllers/auditController.ts';
import { requireAuth } from '../middleware/auth.ts';

const router = Router();

router.use(requireAuth);

router.get('/', listAuditLogs);
router.get('/verify', verifyAuditLogs);

export default router;
