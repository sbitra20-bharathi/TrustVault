import React, { useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { FileText, Upload } from 'lucide-react';
import { Alert } from '../components/Alert.tsx';
import {
  api,
  getApiErrorMessage,
  type DocumentItem,
} from '../services/api.ts';
import { formatBytes } from '../utils/formatters.ts';

const ALLOWED_EXTENSIONS = ['.pdf', '.doc', '.docx', '.txt'];
const MAX_BYTES = 10 * 1024 * 1024;

export function UploadDocumentPage() {
  const navigate = useNavigate();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [dragActive, setDragActive] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSelectedFile = (candidate: File | null) => {
    setError(null);
    if (!candidate) return;

    const ext = `.${candidate.name.split('.').pop()?.toLowerCase() || ''}`;
    if (!ALLOWED_EXTENSIONS.includes(ext)) {
      setError('Only PDF, DOC, DOCX, and TXT files are permitted.');
      return;
    }

    if (candidate.size === 0) {
      setError('Selected file is empty.');
      return;
    }

    if (candidate.size > MAX_BYTES) {
      setError('File exceeds the 10 MB maximum upload limit.');
      return;
    }

    setFile(candidate);
    if (!title.trim()) {
      setTitle(candidate.name.replace(/\.[^/.]+$/, ''));
    }
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragActive(false);
    const dropped = e.dataTransfer.files?.[0] || null;
    handleSelectedFile(dropped);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!file) {
      setError('Please choose a document file to upload.');
      return;
    }

    setUploading(true);
    try {
      const formData = new FormData();
      formData.append('file', file);
      formData.append('title', title.trim() || file.name);
      formData.append('description', description.trim());

      const res = await api.post<{ document: DocumentItem }>('/documents', formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
      });

      navigate(`/documents/${res.data.document.id}`, {
        state: { justUploaded: true },
      });
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to upload document.'));
    } finally {
      setUploading(false);
    }
  };

  return (
    <div className="mx-auto max-w-2xl space-y-6">
      <div>
        <h2 className="font-display text-[22px] font-semibold tracking-[-0.022em] text-[#0B1220]">
          Upload Document
        </h2>
        <p className="mt-1 text-[13.5px] text-slate-500">
          Files are validated on the server, stored privately without public URLs,
          and accessible only to you until shared.
        </p>
      </div>

      {error && <Alert variant="error" message={error} onDismiss={() => setError(null)} />}

      <form
        onSubmit={handleSubmit}
        className="overflow-hidden rounded-lg border border-slate-200/90 bg-white shadow-[0_1px_2px_rgba(11,18,32,0.03)]"
      >
        <div className="space-y-5 p-6 sm:p-7">
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={handleDrop}
            onClick={() => fileInputRef.current?.click()}
            className={`flex cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed px-6 py-10 text-center transition-colors duration-150 ${
              dragActive
                ? 'border-[#1D4ED8] bg-blue-50/50'
                : 'border-slate-300 bg-slate-50/50 hover:border-slate-400 hover:bg-slate-50'
            }`}
          >
            <input
              ref={fileInputRef}
              type="file"
              accept=".pdf,.doc,.docx,.txt"
              className="hidden"
              onChange={(e) => handleSelectedFile(e.target.files?.[0] || null)}
            />

            {file ? (
              <div className="space-y-2">
                <span className="mx-auto flex h-10 w-10 items-center justify-center rounded-lg border border-blue-200 bg-blue-50 text-[#1D4ED8]">
                  <FileText className="h-5 w-5" />
                </span>
                <p className="text-[13.5px] font-medium text-[#0B1220]">{file.name}</p>
                <p className="font-mono text-xs text-slate-500 tabular-nums">
                  {formatBytes(file.size)} · Click to replace file
                </p>
              </div>
            ) : (
              <div className="space-y-2">
                <span className="mx-auto flex h-10 w-10 items-center justify-center rounded-lg border border-slate-200 bg-white text-slate-500">
                  <Upload className="h-4 w-4" />
                </span>
                <p className="text-[13.5px] font-medium text-[#0B1220]">
                  Drop a file here, or click to browse
                </p>
                <p className="text-xs text-slate-500">
                  Allowed formats: PDF, DOC, DOCX, TXT · Max size: 10 MB
                </p>
              </div>
            )}
          </div>

          <div>
            <label
              htmlFor="doc-title"
              className="mb-1.5 block text-[13px] font-medium text-slate-700"
            >
              Document title
            </label>
            <input
              id="doc-title"
              type="text"
              required
              maxLength={200}
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Q4 Security Architecture Specification"
              className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-[13.5px] text-[#0B1220] transition-colors duration-150 placeholder:text-slate-400 hover:border-slate-400 focus:border-[#1D4ED8] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/15"
            />
          </div>

          <div>
            <label
              htmlFor="doc-desc"
              className="mb-1.5 block text-[13px] font-medium text-slate-700"
            >
              Description (optional)
            </label>
            <textarea
              id="doc-desc"
              rows={3}
              maxLength={1000}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Brief summary or classification notes for authorized recipients…"
              className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-[13.5px] text-[#0B1220] transition-colors duration-150 placeholder:text-slate-400 hover:border-slate-400 focus:border-[#1D4ED8] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/15"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200/80 bg-slate-50/70 px-6 py-3.5 sm:px-7">
          <p className="text-xs text-slate-500">
            Default access: Private (owner only)
          </p>
          <button
            type="submit"
            disabled={uploading || !file}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#1D4ED8] px-4 py-2 text-[13px] font-medium text-white transition-colors duration-150 hover:bg-[#1E40AF] disabled:cursor-not-allowed disabled:opacity-60 whitespace-nowrap"
          >
            <Upload className="h-3.5 w-3.5" />
            {uploading ? 'Uploading securely…' : 'Upload to Vault'}
          </button>
        </div>
      </form>
    </div>
  );
}
