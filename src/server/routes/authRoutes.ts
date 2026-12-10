import { Router } from 'express';
import {
  changePassword,
  forgotPassword,
  getMe,
  googleLogin,
  listMySessions,
  login,
  logout,
  lookupUserByEmail,
  register,
  resetPassword,
  revokeMySession,
  verifyGoogleRecovery,
  verifyResetOtp,
} from '../controllers/authController.ts';
import { requireAdmin, requireAuth } from '../middleware/auth.ts';
import {
  forgotPasswordRateLimit,
  loginRateLimit,
  registerRateLimit,
  resetPasswordRateLimit,
  verifyResetOtpRateLimit,
} from '../middleware/rateLimit.ts';

const router = Router();

router.post('/register', registerRateLimit, register);
router.post('/login', loginRateLimit, login);
router.post('/forgot-password', forgotPasswordRateLimit, forgotPassword);
router.post('/forgot-password/verify-google', verifyResetOtpRateLimit, verifyGoogleRecovery);
router.post('/verify-reset-otp', verifyResetOtpRateLimit, verifyResetOtp);
router.post('/reset-password', resetPasswordRateLimit, resetPassword);
router.post('/google', googleLogin);
router.post('/logout', requireAuth, logout);
router.get('/me', requireAuth, getMe);
router.get('/sessions', requireAuth, listMySessions);
router.delete('/sessions/:sessionId', requireAuth, revokeMySession);
router.post('/change-password', requireAuth, changePassword);
router.get('/users/lookup', requireAuth, requireAdmin, lookupUserByEmail);

export default router;
