import { Router } from 'express';
import multer from 'multer';
import {
  deleteDocument,
  downloadDocumentContent,
  getDashboardSummary,
  getDocumentAuditHistory,
  getDocumentDetails,
  listMyDocuments,
  listSharedWithMe,
  removeSharedDocumentForRecipient,
  revokeDocumentAccess,
  shareDocument,
  updateDocumentPermission,
  uploadDocument,
  viewDocumentContent,
} from '../controllers/documentController.ts';
import { requireAuth } from '../middleware/auth.ts';
import { requireDocumentAccess } from '../middleware/documentAuth.ts';
import { MAX_FILE_SIZE_BYTES } from '../utils/fileValidation.ts';

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: MAX_FILE_SIZE_BYTES,
    files: 1,
  },
});

const router = Router();

router.use(requireAuth);
router.use((_req, res, next) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Pragma', 'no-cache');
  next();
});

router.get('/dashboard', getDashboardSummary);
router.get('/mine', listMyDocuments);
router.get('/shared', listSharedWithMe);
router.delete('/shared/:id', removeSharedDocumentForRecipient);
router.post(
  '/',
  (req, res, next) => {
    upload.single('file')(req, res, (err) => {
      if (err instanceof multer.MulterError) {
        if (err.code === 'LIMIT_FILE_SIZE') {
          res.status(400).json({
            error: `File exceeds the maximum allowed size of ${MAX_FILE_SIZE_BYTES / (1024 * 1024)} MB.`,
          });
          return;
        }
        res.status(400).json({ error: err.message });
        return;
      }
      if (err) {
        res.status(400).json({ error: 'File upload failed.' });
        return;
      }
      next();
    });
  },
  uploadDocument
);

// G1, G2, G3, G4 strictly enforced via server-side authorization middleware
router.get('/:id', requireDocumentAccess('VIEW'), getDocumentDetails);
router.get('/:id/view', requireDocumentAccess('VIEW'), viewDocumentContent);
router.get(
  '/:id/download',
  requireDocumentAccess('DOWNLOAD'),
  downloadDocumentContent
);
router.post('/:id/share', requireDocumentAccess('OWNER_ONLY'), shareDocument);
router.patch(
  '/:id/permissions/:targetUserId',
  requireDocumentAccess('OWNER_ONLY'),
  updateDocumentPermission
);
router.post(
  '/:id/revoke',
  requireDocumentAccess('OWNER_ONLY'),
  revokeDocumentAccess
);
router.delete(
  '/:id/permissions/:targetUserId',
  requireDocumentAccess('OWNER_ONLY'),
  revokeDocumentAccess
);
router.delete('/:id', requireDocumentAccess('OWNER_ONLY'), deleteDocument);
router.get(
  '/:id/audit',
  requireDocumentAccess('OWNER_ONLY'),
  getDocumentAuditHistory
);

export default router;
