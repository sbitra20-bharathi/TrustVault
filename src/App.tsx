import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { Layout } from './components/Layout.tsx';
import { ProtectedRoute } from './components/ProtectedRoute.tsx';
import { AuthProvider } from './context/AuthContext.tsx';
import { AdminDashboardPage } from './pages/AdminDashboardPage.tsx';
import { AuditLogsPage } from './pages/AuditLogsPage.tsx';
import { DashboardPage } from './pages/DashboardPage.tsx';
import { DocumentDetailsPage } from './pages/DocumentDetailsPage.tsx';
import { ForgotPasswordPage } from './pages/ForgotPasswordPage.tsx';
import { LoginPage } from './pages/LoginPage.tsx';
import { MyDocumentsPage } from './pages/MyDocumentsPage.tsx';
import { ResetPasswordPage } from './pages/ResetPasswordPage.tsx';
import { ShareDocumentPage } from './pages/ShareDocumentPage.tsx';
import { SharedWithMePage } from './pages/SharedWithMePage.tsx';
import { SignupPage } from './pages/SignupPage.tsx';
import { UploadDocumentPage } from './pages/UploadDocumentPage.tsx';
import { UserProfilePage } from './pages/UserProfilePage.tsx';

function AppShell({ children }: { children: React.ReactNode }) {
  return (
    <ProtectedRoute>
      <Layout>{children}</Layout>
    </ProtectedRoute>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/signup" element={<SignupPage />} />
          <Route path="/forgot-password" element={<ForgotPasswordPage />} />
          <Route path="/reset-password" element={<ResetPasswordPage />} />

          <Route
            path="/"
            element={
              <AppShell>
                <DashboardPage />
              </AppShell>
            }
          />
          <Route
            path="/documents"
            element={
              <AppShell>
                <MyDocumentsPage />
              </AppShell>
            }
          />
          <Route
            path="/documents/:id"
            element={
              <AppShell>
                <DocumentDetailsPage />
              </AppShell>
            }
          />
          <Route
            path="/upload"
            element={
              <AppShell>
                <UploadDocumentPage />
              </AppShell>
            }
          />
          <Route
            path="/shared"
            element={
              <AppShell>
                <SharedWithMePage />
              </AppShell>
            }
          />
          <Route
            path="/share"
            element={
              <AppShell>
                <ShareDocumentPage />
              </AppShell>
            }
          />
          <Route
            path="/share/:id"
            element={
              <AppShell>
                <ShareDocumentPage />
              </AppShell>
            }
          />
          <Route
            path="/audit"
            element={
              <AppShell>
                <AuditLogsPage />
              </AppShell>
            }
          />
          <Route
            path="/profile"
            element={
              <AppShell>
                <UserProfilePage />
              </AppShell>
            }
          />
          <Route
            path="/admin"
            element={
              <AppShell>
                <AdminDashboardPage />
              </AppShell>
            }
          />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </AuthProvider>
    </BrowserRouter>
  );
}
