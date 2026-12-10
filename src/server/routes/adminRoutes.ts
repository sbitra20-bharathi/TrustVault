import { Router } from 'express';
import {
  claimInitialAdmin,
  getAdminBootstrapStatus,
  getAdminOverview,
  listAllDocuments,
  listAllUsers,
  updateUserRole,
} from '../controllers/adminController.ts';
import { requireAdmin, requireAuth } from '../middleware/auth.ts';
import { adminBootstrapRateLimit } from '../middleware/rateLimit.ts';

const router = Router();

router.use(requireAuth);

router.get('/bootstrap-status', getAdminBootstrapStatus);
router.post('/bootstrap', adminBootstrapRateLimit, claimInitialAdmin);

router.get('/overview', requireAdmin, getAdminOverview);
router.get('/users', requireAdmin, listAllUsers);
router.patch('/users/:userId/role', requireAdmin, updateUserRole);
router.get('/documents', requireAdmin, listAllDocuments);

export default router;
