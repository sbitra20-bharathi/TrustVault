import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { signInWithPopup } from 'firebase/auth';
import { auth, googleAuthProvider } from '../lib/firebase.ts';
import { api, type UserProfile } from '../services/api.ts';

interface AuthContextValue {
  user: UserProfile | null;
  loading: boolean;
  adminSetupAvailable: boolean;
  refreshUser: () => Promise<void>;
  loginWithPassword: (email: string, password: string) => Promise<void>;
  registerWithPassword: (name: string, email: string, password: string) => Promise<void>;
  loginWithGoogle: () => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [adminSetupAvailable, setAdminSetupAvailable] = useState(false);
  const [loading, setLoading] = useState(true);

  const refreshUser = useCallback(async () => {
    try {
      const res = await api.get<{
        user: UserProfile;
        adminSetupAvailable: boolean;
      }>('/auth/me');
      setUser(res.data.user);
      setAdminSetupAvailable(Boolean(res.data.adminSetupAvailable));
    } catch {
      setUser(null);
      setAdminSetupAvailable(false);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshUser();

    const handleFocusSync = () => {
      if (document.visibilityState === 'visible') {
        void refreshUser();
      }
    };

    window.addEventListener('focus', handleFocusSync);
    document.addEventListener('visibilitychange', handleFocusSync);
    return () => {
      window.removeEventListener('focus', handleFocusSync);
      document.removeEventListener('visibilitychange', handleFocusSync);
    };
  }, [refreshUser]);

  const loginWithPassword = async (email: string, password: string) => {
    const res = await api.post<{ user: UserProfile }>('/auth/login', {
      email,
      password,
    });
    setUser(res.data.user);
    await refreshUser();
  };

  const registerWithPassword = async (
    name: string,
    email: string,
    password: string
  ) => {
    const res = await api.post<{ user: UserProfile }>('/auth/register', {
      name,
      email,
      password,
    });
    setUser(res.data.user);
    await refreshUser();
  };

  const loginWithGoogle = async () => {
    const credential = await signInWithPopup(auth, googleAuthProvider);
    const idToken = await credential.user.getIdToken();
    const res = await api.post<{ user: UserProfile }>('/auth/google', {
      idToken,
    });
    setUser(res.data.user);
    await refreshUser();
  };

  const logout = async () => {
    try {
      await api.post('/auth/logout');
    } finally {
      setUser(null);
      setAdminSetupAvailable(false);
    }
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        adminSetupAvailable,
        refreshUser,
        loginWithPassword,
        registerWithPassword,
        loginWithGoogle,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
