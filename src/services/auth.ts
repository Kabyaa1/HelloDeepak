// Module imports and dependencies.
import { supabase } from './supabase';

/**
 * Normalized authentication operation result preventing raw backend leaks.
 */
export interface AuthOperationResult {
  ok: boolean;
  errorMessage?: string;
  userId?: string;
}

/**
 * Builds an origin-confined redirect URL for email verification and password reset links.
 */
function buildRedirectUrl(path: string): string | undefined {
  if (typeof window === 'undefined') {
    return undefined;
  }
  return `${window.location.origin}${path}`;
}

/**
 * Signs an existing user in using Supabase email and password authentication.
 */
export async function signInWithEmail(
  email: string,
  password: string
): Promise<AuthOperationResult> {
  if (!supabase) {
    return { ok: false, errorMessage: 'not_configured' };
  }
  const { data, error } = await supabase.auth.signInWithPassword({
    email: email.trim().toLowerCase(),
    password,
  });
  if (error) {
    return { ok: false, errorMessage: error.message };
  }
  return { ok: true, userId: data.user?.id };
}

/**
 * Registers a new user while withholding privileged role fields from client metadata.
 */
export async function signUpWithEmail(
  fullName: string,
  email: string,
  password: string
): Promise<AuthOperationResult> {
  if (!supabase) {
    return { ok: false, errorMessage: 'not_configured' };
  }
  const { error } = await supabase.auth.signUp({
    email: email.trim().toLowerCase(),
    password,
    options: {
      emailRedirectTo: buildRedirectUrl('/verify-email'),
      data: {
        full_name: fullName.trim(),
      },
    },
  });
  if (error) {
    return { ok: false, errorMessage: error.message };
  }
  return { ok: true };
}

/**
 * Ends the active Supabase session and clears session tokens securely.
 */
export async function signOutCurrentUser(): Promise<AuthOperationResult> {
  if (!supabase) {
    return { ok: true };
  }
  const { error } = await supabase.auth.signOut();
  if (error) {
    return { ok: false, errorMessage: error.message };
  }
  return { ok: true };
}

/**
 * Requests a password recovery email pointing to the origin-verified reset route.
 */
export async function requestPasswordReset(email: string): Promise<AuthOperationResult> {
  if (!supabase) {
    return { ok: false, errorMessage: 'not_configured' };
  }
  const { error } = await supabase.auth.resetPasswordForEmail(
    email.trim().toLowerCase(),
    { redirectTo: buildRedirectUrl('/reset-password') }
  );
  if (error) {
    return { ok: false, errorMessage: error.message };
  }
  return { ok: true };
}

/**
 * Updates the password of the currently authenticated recovery session.
 */
export async function updateCurrentPassword(newPassword: string): Promise<AuthOperationResult> {
  if (!supabase) {
    return { ok: false, errorMessage: 'not_configured' };
  }
  const { error } = await supabase.auth.updateUser({ password: newPassword });
  if (error) {
    return { ok: false, errorMessage: error.message };
  }
  return { ok: true };
}

/**
 * Re-sends a signup confirmation email when verification is still pending.
 */
export async function resendVerificationEmail(email: string): Promise<AuthOperationResult> {
  if (!supabase) {
    return { ok: false, errorMessage: 'not_configured' };
  }
  const { error } = await supabase.auth.resend({
    type: 'signup',
    email: email.trim().toLowerCase(),
    options: { emailRedirectTo: buildRedirectUrl('/verify-email') },
  });
  if (error) {
    return { ok: false, errorMessage: error.message };
  }
  return { ok: true };
}
