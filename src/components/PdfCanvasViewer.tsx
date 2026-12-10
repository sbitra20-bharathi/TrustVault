import { useEffect, useRef, useState } from 'react';
import {
  ChevronLeft,
  ChevronRight,
  Maximize2,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import * as pdfjsLib from 'pdfjs-dist';
import pdfWorkerUrl from 'pdfjs-dist/build/pdf.worker.min.mjs?url';

pdfjsLib.GlobalWorkerOptions.workerSrc = pdfWorkerUrl;

interface PdfCanvasViewerProps {
  data: Uint8Array;
  title: string;
  canDownload: boolean;
  onBeforePageChange?: () => Promise<boolean>;
}

export function PdfCanvasViewer({
  data,
  title,
  canDownload,
  onBeforePageChange,
}: PdfCanvasViewerProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [pdfDoc, setPdfDoc] = useState<pdfjsLib.PDFDocumentProxy | null>(null);
  const [pageNumber, setPageNumber] = useState(1);
  const [numPages, setNumPages] = useState(0);
  const [scale, setScale] = useState(1.15);
  const [rendering, setRendering] = useState(false);
  const [verifyingPage, setVerifyingPage] = useState(false);
  const [renderError, setRenderError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    setRenderError(null);
    setPdfDoc(null);
    setNumPages(0);
    setPageNumber(1);

    // Clone buffer so PDF.js worker transfer never detaches the caller's Uint8Array
    const loadingTask = pdfjsLib.getDocument({
      data: data.slice(),
      useSystemFonts: true,
    });

    loadingTask.promise
      .then((loaded) => {
        if (cancelled) return;
        setPdfDoc(loaded);
        setNumPages(loaded.numPages);
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        const msg =
          err instanceof Error ? err.message : 'Unable to render PDF document.';
        setRenderError(`PDF rendering error: ${msg}`);
      });

    return () => {
      cancelled = true;
      loadingTask.destroy().catch(() => {});
    };
  }, [data]);

  useEffect(() => {
    if (!pdfDoc || numPages === 0 || !canvasRef.current) return;

    let cancelled = false;
    let activeRenderTask: pdfjsLib.RenderTask | null = null;
    setRendering(true);
    setRenderError(null);

    const safePage = Math.min(Math.max(1, pageNumber), numPages);

    pdfDoc
      .getPage(safePage)
      .then((page) => {
        if (cancelled || !canvasRef.current) return;

        const viewport = page.getViewport({ scale });
        const dpr = Math.min(window.devicePixelRatio || 1, 2);
        const canvas = canvasRef.current;
        const ctx = canvas.getContext('2d');
        if (!ctx) return;

        canvas.width = Math.floor(viewport.width * dpr);
        canvas.height = Math.floor(viewport.height * dpr);
        canvas.style.width = `${Math.floor(viewport.width)}px`;
        canvas.style.height = `${Math.floor(viewport.height)}px`;

        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

        activeRenderTask = page.render({
          canvasContext: ctx,
          viewport,
          canvas,
        });

        return activeRenderTask.promise;
      })
      .then(() => {
        if (!cancelled) setRendering(false);
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        const name = (err as { name?: string })?.name;
        if (name === 'RenderingCancelledException') return;
        setRendering(false);
        setRenderError('Failed to render PDF page.');
      });

    return () => {
      cancelled = true;
      if (activeRenderTask) {
        activeRenderTask.cancel();
      }
    };
  }, [pdfDoc, numPages, pageNumber, scale]);

  const navigateToPage = async (nextPage: number) => {
    const clamped = Math.min(Math.max(1, nextPage), Math.max(1, numPages));
    if (clamped === pageNumber) return;

    if (onBeforePageChange) {
      setVerifyingPage(true);
      try {
        const allowed = await onBeforePageChange();
        if (!allowed) return;
      } finally {
        setVerifyingPage(false);
      }
    }

    setPageNumber(clamped);
    containerRef.current?.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleFitWidth = async () => {
    if (!pdfDoc || numPages === 0 || !containerRef.current) return;
    try {
      const page = await pdfDoc.getPage(pageNumber);
      const baseViewport = page.getViewport({ scale: 1 });
      const availableWidth = Math.max(320, containerRef.current.clientWidth - 48);
      const fitted = Math.min(2.4, Math.max(0.6, availableWidth / baseViewport.width));
      setScale(Number(fitted.toFixed(2)));
    } catch {
      // Ignore fit-width calculation errors
    }
  };

  if (renderError) {
    return (
      <div className="rounded-md border border-red-200 bg-red-50/70 p-4 text-[13px] text-red-800">
        {renderError}
      </div>
    );
  }

  return (
    <div className="space-y-3">
      {/* Custom inline toolbar — never uses iframes or exposes native browser download controls */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-slate-200/90 bg-slate-50/80 px-3.5 py-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            disabled={pageNumber <= 1 || !pdfDoc || verifyingPage}
            onClick={() => void navigateToPage(pageNumber - 1)}
            className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 transition-colors duration-150 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-45 whitespace-nowrap"
          >
            <ChevronLeft className="h-3.5 w-3.5" />
            Previous
          </button>

          {numPages > 1 ? (
            <label className="inline-flex items-center gap-1.5 text-xs text-slate-600">
              <span className="sr-only">Jump to page</span>
              <select
                aria-label="Select PDF page"
                value={pageNumber}
                disabled={verifyingPage}
                onChange={(e) => void navigateToPage(Number(e.target.value))}
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-800 tabular-nums focus:border-[#1D4ED8] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/15"
              >
                {Array.from({ length: numPages }, (_, idx) => idx + 1).map((n) => (
                  <option key={n} value={n}>
                    Page {n} of {numPages}
                  </option>
                ))}
              </select>
            </label>
          ) : (
            <span className="px-2 font-mono text-xs text-slate-600 tabular-nums whitespace-nowrap">
              Page {numPages > 0 ? pageNumber : 0} of {numPages}
            </span>
          )}

          <button
            type="button"
            disabled={pageNumber >= numPages || !pdfDoc || verifyingPage}
            onClick={() => void navigateToPage(pageNumber + 1)}
            className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 transition-colors duration-150 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-45 whitespace-nowrap"
          >
            Next
            <ChevronRight className="h-3.5 w-3.5" />
          </button>
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            disabled={!pdfDoc || numPages === 0}
            onClick={() => void handleFitWidth()}
            title="Fit to viewer width"
            className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 transition-colors duration-150 hover:bg-slate-50 disabled:opacity-45 whitespace-nowrap"
          >
            <Maximize2 className="h-3.5 w-3.5" />
            Fit Width
          </button>
          <button
            type="button"
            disabled={scale <= 0.6}
            onClick={() =>
              setScale((s) => Math.max(0.6, Number((s - 0.2).toFixed(2))))
            }
            aria-label="Zoom out"
            className="rounded-md border border-slate-300 bg-white p-1.5 text-slate-700 transition-colors duration-150 hover:bg-slate-50 disabled:opacity-45"
          >
            <ZoomOut className="h-3.5 w-3.5" />
          </button>
          <span className="w-11 text-center font-mono text-xs text-slate-700 tabular-nums">
            {Math.round(scale * 100)}%
          </span>
          <button
            type="button"
            disabled={scale >= 2.4}
            onClick={() =>
              setScale((s) => Math.min(2.4, Number((s + 0.2).toFixed(2))))
            }
            aria-label="Zoom in"
            className="rounded-md border border-slate-300 bg-white p-1.5 text-slate-700 transition-colors duration-150 hover:bg-slate-50 disabled:opacity-45"
          >
            <ZoomIn className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {/* Canvas Container */}
      <div
        ref={containerRef}
        className="relative flex max-h-[720px] min-h-[380px] justify-center overflow-auto rounded-md border border-slate-200/90 bg-slate-100/70 p-6 select-none"
        onContextMenu={(e) => {
          if (!canDownload) e.preventDefault();
        }}
      >
        {!pdfDoc ? (
          <div className="flex items-center justify-center py-16 text-[13px] text-slate-500">
            Loading PDF pages…
          </div>
        ) : numPages === 0 ? (
          <div className="flex items-center justify-center py-16 text-[13px] text-slate-500">
            This PDF document contains no renderable pages.
          </div>
        ) : (
          <canvas
            ref={canvasRef}
            aria-label={`Inline preview of ${title}, page ${pageNumber}`}
            draggable={false}
            className={`rounded-sm bg-white shadow-[0_2px_12px_rgba(11,18,32,0.08)] ring-1 ring-slate-900/5 transition-opacity duration-150 ${
              rendering ? 'opacity-60' : 'opacity-100'
            }`}
          />
        )}
      </div>
    </div>
  );
}
