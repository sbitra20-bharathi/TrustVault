import path from 'path';

export const MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024; // 10 MB

export const ALLOWED_EXTENSIONS = ['.pdf', '.doc', '.docx', '.txt'] as const;
export type AllowedExtension = (typeof ALLOWED_EXTENSIONS)[number];

const EXTENSION_MIME_MAP: Record<AllowedExtension, string[]> = {
  '.pdf': ['application/pdf'],
  '.doc': ['application/msword', 'application/octet-stream'],
  '.docx': [
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'application/zip',
    'application/octet-stream',
  ],
  '.txt': ['text/plain', 'application/octet-stream'],
};

const CANONICAL_MIME_MAP: Record<AllowedExtension, string> = {
  '.pdf': 'application/pdf',
  '.doc': 'application/msword',
  '.docx':
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  '.txt': 'text/plain; charset=utf-8',
};

export interface ValidatedUpload {
  extension: AllowedExtension;
  canonicalMimeType: string;
  safeFilename: string;
}

export function sanitizeFilename(rawName: string): string {
  const base = path.basename(rawName || 'document');
  const cleaned = base.replace(/[^a-zA-Z0-9._ -]/g, '_').trim();
  return cleaned.slice(0, 180) || 'document';
}

export function validateUploadedFile(file: {
  originalname: string;
  mimetype: string;
  size: number;
  buffer: Buffer;
}): { ok: true; data: ValidatedUpload } | { ok: false; error: string } {
  if (!file || !file.buffer) {
    return { ok: false, error: 'No file provided.' };
  }

  if (file.size <= 0 || file.buffer.length <= 0) {
    return { ok: false, error: 'Uploaded file is empty.' };
  }

  if (file.size > MAX_FILE_SIZE_BYTES || file.buffer.length > MAX_FILE_SIZE_BYTES) {
    return {
      ok: false,
      error: `File exceeds the maximum allowed size of ${MAX_FILE_SIZE_BYTES / (1024 * 1024)} MB.`,
    };
  }

  const ext = path.extname(file.originalname || '').toLowerCase();
  if (!ALLOWED_EXTENSIONS.includes(ext as AllowedExtension)) {
    return {
      ok: false,
      error: 'Unsupported file type. Only PDF, DOC, DOCX, and TXT files are allowed.',
    };
  }

  const allowedExt = ext as AllowedExtension;
  const normalizedMime = (file.mimetype || '').split(';')[0].trim().toLowerCase();
  const permittedMimes = EXTENSION_MIME_MAP[allowedExt];
  if (!permittedMimes.includes(normalizedMime)) {
    return {
      ok: false,
      error: `MIME type "${normalizedMime}" does not match allowed type for ${allowedExt} files.`,
    };
  }

  // Magic-byte verification for binary formats and executable rejection
  const head = file.buffer.subarray(0, 8);
  const isWindowsExe = head.length >= 2 && head[0] === 0x4d && head[1] === 0x5a; // MZ
  const isElf =
    head.length >= 4 &&
    head[0] === 0x7f &&
    head[1] === 0x45 &&
    head[2] === 0x4c &&
    head[3] === 0x46;
  const isMachO =
    head.length >= 4 &&
    ((head[0] === 0xfe && head[1] === 0xed && head[2] === 0xfa && (head[3] === 0xce || head[3] === 0xcf)) ||
      ((head[0] === 0xce || head[0] === 0xcf) && head[1] === 0xfa && head[2] === 0xed && head[3] === 0xfe));
  const isShebangScript =
    allowedExt !== '.txt' && head.length >= 2 && head[0] === 0x23 && head[1] === 0x21; // #!

  if (isWindowsExe || isElf || isMachO || isShebangScript) {
    return { ok: false, error: 'Executable binaries and scripts are strictly prohibited.' };
  }

  if (allowedExt === '.pdf') {
    const pdfHeader = file.buffer.subarray(0, 5).toString('ascii');
    if (pdfHeader !== '%PDF-') {
      return {
        ok: false,
        error: 'Invalid PDF file signature. The uploaded file does not appear to be a valid PDF.',
      };
    }
  }

  if (allowedExt === '.doc') {
    // Strict OLE2 Compound File Binary Format (CFBF) validation:
    // - Minimum 512-byte OLE2 header sector
    // - Exact 8-byte OLE2 signature: D0 CF 11 E0 A1 B1 1A E1
    // - Valid CFBF major version (0x0003 or 0x0004) at bytes 26..27
    // - Mandatory little-endian byte-order marker (FE FF) at bytes 28..29
    const OLE2_MAGIC = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
    const hasOle2Magic =
      file.buffer.length >= 512 &&
      OLE2_MAGIC.every((byte, idx) => file.buffer[idx] === byte);
    const hasValidMajorVersion =
      file.buffer.length >= 30 &&
      (file.buffer[26] === 0x03 || file.buffer[26] === 0x04) &&
      file.buffer[27] === 0x00;
    const hasValidByteOrder =
      file.buffer.length >= 30 &&
      file.buffer[28] === 0xfe &&
      file.buffer[29] === 0xff;

    if (!hasOle2Magic || !hasValidMajorVersion || !hasValidByteOrder) {
      return {
        ok: false,
        error:
          'Invalid DOC file signature. Only valid OLE2 Microsoft Word (.doc) binary documents are permitted.',
      };
    }
  }

  if (allowedExt === '.docx') {
    const isZip = head.length >= 2 && head[0] === 0x50 && head[1] === 0x4b; // PK
    if (!isZip) {
      return {
        ok: false,
        error: 'Invalid DOCX archive signature. The uploaded file is not a valid DOCX document.',
      };
    }
  }

  if (allowedExt === '.txt') {
    // Reject binary files masquerading as plain text
    const sample = file.buffer.subarray(0, Math.min(file.buffer.length, 4096));
    if (sample.includes(0x00)) {
      return {
        ok: false,
        error: 'Invalid TXT file: binary null bytes detected.',
      };
    }
  }

  return {
    ok: true,
    data: {
      extension: allowedExt,
      canonicalMimeType: CANONICAL_MIME_MAP[allowedExt],
      safeFilename: sanitizeFilename(file.originalname),
    },
  };
}
