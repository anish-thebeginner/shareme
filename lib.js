import { randomBytes, createHash } from 'node:crypto';
export const newToken = () => randomBytes(32).toString('base64url'); // 256 bits, CSPRNG
export const sha = (s) => createHash('sha256').update(s).digest('hex');
export const isExpired = (row, now = Date.now()) =>
  row.expires <= now || (row.max_dl != null && row.dl >= row.max_dl);
export const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
export const MSG = {
  expired: 'This link has expired and the file is no longer available.',
  prompt: 'This file is protected. Enter the password to continue.',
  wrong: 'Incorrect password. Please try again.',
  limited: 'Too many attempts. Please wait a few minutes and try again.',
  invalid: 'This link is invalid or has been removed.',
  upfail: 'Upload failed. Your progress was saved; retry to resume.',
  manage: 'Save your manage link now. It cannot be recovered and is the only way to delete this file early.',
};
