import { useEffect, useRef, useState, type ReactNode } from 'react'
import {
  GlobalWorkerOptions,
  getDocument,
  type PDFDocumentProxy,
} from 'pdfjs-dist'
import pdfWorkerUrl from 'pdfjs-dist/build/pdf.worker.min.mjs?url'
import { Spinner } from '@/components/ui'

GlobalWorkerOptions.workerSrc = pdfWorkerUrl

export interface PageRenderContext {
  pageNumber: number
  width: number
  height: number
}

export interface PdfDocumentViewerProps {
  pdfBytes: Uint8Array | null
  zoom?: number
  onPageCount?: (count: number) => void
  onPlaceAtCenter?: (page: number) => void
  onPageDrop?: (
    pageNumber: number,
    normX: number,
    normY: number,
    event: React.DragEvent<HTMLDivElement>,
  ) => void
  onPageClick?: (
    pageNumber: number,
    normX: number,
    normY: number,
    event: React.MouseEvent<HTMLDivElement>,
  ) => void
  renderPageOverlay?: (ctx: PageRenderContext) => ReactNode
  className?: string
}

export function PdfDocumentViewer({
  pdfBytes,
  zoom = 1,
  onPlaceAtCenter,
  onPageCount,
  onPageDrop,
  onPageClick,
  renderPageOverlay,
  className = '',
}: PdfDocumentViewerProps) {
  const containerRef = useRef<HTMLDivElement | null>(null)
  const [containerWidth, setContainerWidth] = useState<number>(740)
  const [pdfDoc, setPdfDoc] = useState<PDFDocumentProxy | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState<boolean>(false)

  useEffect(() => {
    const el = containerRef.current
    if (!el) return
    const updateWidth = () => {
      const w = el.clientWidth
      if (w > 0) setContainerWidth(w)
    }
    updateWidth()
    const observer = new ResizeObserver(updateWidth)
    observer.observe(el)
    return () => observer.disconnect()
  }, [])

  useEffect(() => {
    if (!pdfBytes) {
      setPdfDoc(null)
      return
    }
    let cancelled = false
    setLoading(true)
    setError(null)

    const task = getDocument({ data: pdfBytes.slice() })
    task.promise
      .then((doc) => {
        if (cancelled) {
          void doc.destroy()
          return
        }
        setPdfDoc(doc)
        setLoading(false)
        onPageCount?.(doc.numPages)
      })
      .catch((err: unknown) => {
        if (cancelled) return
        setLoading(false)
        setError(err instanceof Error ? err.message : 'Unable to render PDF document.')
      })

    return () => {
      cancelled = true
      void task.destroy()
    }
  }, [pdfBytes, onPageCount])

  const targetBaseWidth = Math.min(Math.max(containerWidth - 16, 260), 820)
  const targetWidth = Math.round(targetBaseWidth * zoom)

  return (
    <div
      ref={containerRef}
      className={`w-full flex flex-col items-center gap-5 ${className}`}
    >
      {loading && <Spinner label="Rendering document…" />}
      {error && (
        <div className="rounded-xl border border-[var(--danger)]/30 bg-[var(--danger-soft)] px-4 py-3 text-sm text-[var(--danger-text)]">
          {error}
        </div>
      )}
      {pdfDoc &&
        Array.from({ length: pdfDoc.numPages }, (_, idx) => idx + 1).map((pageNumber) => (
          <PdfPageCanvas
            key={`${pdfDoc.fingerprints[0] ?? 'doc'}-${pageNumber}`}
            pdfDoc={pdfDoc}
            pageNumber={pageNumber}
            targetWidth={targetWidth}
            onPlaceAtCenter={onPlaceAtCenter}
            onDrop={onPageDrop}
            onClick={onPageClick}
            renderOverlay={renderPageOverlay}
          />
        ))}
    </div>
  )
}

interface PdfPageCanvasProps {
  pdfDoc: PDFDocumentProxy
  pageNumber: number
  targetWidth: number
  onPlaceAtCenter?: (page: number) => void
  onDrop?: PdfDocumentViewerProps['onPageDrop']
  onClick?: PdfDocumentViewerProps['onPageClick']
  renderOverlay?: PdfDocumentViewerProps['renderPageOverlay']
}

function PdfPageCanvas({
  pdfDoc,
  pageNumber,
  targetWidth,
  onPlaceAtCenter,
  onDrop,
  onClick,
  renderOverlay,
}: PdfPageCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null)
  const frameRef = useRef<HTMLDivElement | null>(null)
  const [size, setSize] = useState<{ width: number; height: number }>({
    width: targetWidth,
    height: Math.round(targetWidth * (792 / 612)),
  })

  useEffect(() => {
    let cancelled = false
    let activeRender: { cancel: () => void; promise: Promise<void> } | null = null

    pdfDoc
      .getPage(pageNumber)
      .then((page) => {
        if (cancelled) return
        const unscaled = page.getViewport({ scale: 1 })
        const scale = targetWidth / unscaled.width
        const viewport = page.getViewport({ scale })
        const dpr = Math.min(window.devicePixelRatio || 1, 2)

        const width = Math.round(viewport.width)
        const height = Math.round(viewport.height)
        setSize({ width, height })

        const canvas = canvasRef.current
        if (!canvas) return
        canvas.width = Math.round(viewport.width * dpr)
        canvas.height = Math.round(viewport.height * dpr)
        canvas.style.width = `${width}px`
        canvas.style.height = `${height}px`

        const renderTask = page.render({
          canvas,
          viewport,
          transform: dpr !== 1 ? [dpr, 0, 0, dpr, 0, 0] : undefined,
        })
        activeRender = renderTask
        return renderTask.promise.catch((err: unknown) => {
          if (err instanceof Error && err.name === 'RenderingCancelledException') {
            return
          }
          throw err
        })
      })
      .catch(() => {
        // Handled cleanly on unmount/re-render
      })

    return () => {
      cancelled = true
      activeRender?.cancel()
    }
  }, [pdfDoc, pageNumber, targetWidth])

  const getNormalizedPoint = (clientX: number, clientY: number) => {
    const rect = frameRef.current?.getBoundingClientRect()
    if (!rect || rect.width === 0 || rect.height === 0) return { x: 0.5, y: 0.5 }
    return {
      x: Math.max(0, Math.min(1, (clientX - rect.left) / rect.width)),
      y: Math.max(0, Math.min(1, (clientY - rect.top) / rect.height)),
    }
  }

  return (
    <div className="flex flex-col items-center gap-1.5">
      <div
        ref={frameRef}
        data-pdf-page={pageNumber}
        className="pdf-page-frame relative select-none overflow-hidden rounded-[2px]"
        style={{ width: `${size.width}px`, height: `${size.height}px` }}
        onDragOver={
          onDrop
            ? (e) => {
                e.preventDefault()
                e.dataTransfer.dropEffect = 'copy'
              }
            : undefined
        }
        onDrop={
          onDrop
            ? (e) => {
                e.preventDefault()
                const pt = getNormalizedPoint(e.clientX, e.clientY)
                onDrop(pageNumber, pt.x, pt.y, e)
              }
            : undefined
        }
        onClick={
          onClick
            ? (e) => {
                const pt = getNormalizedPoint(e.clientX, e.clientY)
                onClick(pageNumber, pt.x, pt.y, e)
              }
            : undefined
        }
      >
        <canvas ref={canvasRef} className="block" />
        <div className="absolute inset-0">
          {renderOverlay?.({
            pageNumber,
            width: size.width,
            height: size.height,
          })}
        </div>
      </div>
      {onPlaceAtCenter && (
        <button type="button" className="text-xs text-[var(--brand)] underline"
          onClick={() => onPlaceAtCenter(pageNumber)}>Place field at center of page {pageNumber}</button>
      )}
      <span className="text-[11px] font-medium text-[var(--text-muted)]">
        Page {pageNumber} of {pdfDoc.numPages}
      </span>
    </div>
  )
}
