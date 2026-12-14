/**
 * Minimal deterministic PDF 1.4 generator for mock-mode sample documents.
 * Produces clean, valid multi-page PDFs rendered by pdf.js with standard
 * built-in Type1 Helvetica fonts (no external assets or fixtures required).
 */

export interface SamplePdfSpec {
  title: string
  subtitle: string
  reference: string
  parties: string
  bodyParagraphs: string[]
  footerNote: string
}

function escapePdfText(input: string): string {
  return input
    .replaceAll('\\', '\\\\')
    .replaceAll('(', '\\(')
    .replaceAll(')', '\\)')
    .replace(/[^\x20-\x7e]/g, ' ')
}

function wrapLines(text: string, maxChars: number): string[] {
  const words = text.split(/\s+/)
  const lines: string[] = []
  let current = ''
  for (const word of words) {
    if (!current) {
      current = word
    } else if (current.length + 1 + word.length <= maxChars) {
      current += ` ${word}`
    } else {
      lines.push(current)
      current = word
    }
  }
  if (current) lines.push(current)
  return lines
}

function buildPage1Stream(spec: SamplePdfSpec): string {
  const ops: string[] = []

  // Top subtle accent bar
  ops.push('0.145 0.388 0.922 rg')
  ops.push('54 748 504 4 re f')

  // Header
  ops.push('0.06 0.09 0.16 rg')
  ops.push('BT')
  ops.push('/F2 18 Tf')
  ops.push(`54 718 Td (${escapePdfText(spec.title)}) Tj`)
  ops.push('ET')

  ops.push('0.39 0.45 0.55 rg')
  ops.push('BT')
  ops.push('/F1 10.5 Tf')
  ops.push(`54 698 Td (${escapePdfText(spec.subtitle)}) Tj`)
  ops.push(`54 682 Td (Reference: ${escapePdfText(spec.reference)}) Tj`)
  ops.push('ET')

  // Metadata box
  ops.push('0.96 0.97 0.99 rg')
  ops.push('54 628 504 38 re f')
  ops.push('0.88 0.91 0.94 RG 0.75 w')
  ops.push('54 628 504 38 re S')

  ops.push('0.12 0.16 0.23 rg')
  ops.push('BT')
  ops.push('/F2 9.5 Tf')
  ops.push('66 651 Td (PARTIES) Tj')
  ops.push('/F1 10 Tf')
  ops.push(`66 636 Td (${escapePdfText(spec.parties)}) Tj`)
  ops.push('ET')

  // Body paragraphs
  let cursorY = 598
  ops.push('0.12 0.16 0.23 rg')
  for (let i = 0; i < spec.bodyParagraphs.length; i++) {
    const paragraph = spec.bodyParagraphs[i] ?? ''
    const headingMatch = /^(\d+\.\s+[^.]+)\.\s*(.*)$/.exec(paragraph)
    if (headingMatch) {
      const heading = headingMatch[1] ?? ''
      const rest = headingMatch[2] ?? ''
      ops.push('BT')
      ops.push('/F2 11 Tf')
      ops.push(`54 ${cursorY} Td (${escapePdfText(heading)}) Tj`)
      ops.push('ET')
      cursorY -= 16

      const lines = wrapLines(rest, 86)
      for (const line of lines) {
        if (cursorY < 90) break
        ops.push('BT')
        ops.push('/F1 10 Tf')
        ops.push(`54 ${cursorY} Td (${escapePdfText(line)}) Tj`)
        ops.push('ET')
        cursorY -= 14.5
      }
      cursorY -= 12
    } else {
      const lines = wrapLines(paragraph, 86)
      for (const line of lines) {
        if (cursorY < 90) break
        ops.push('BT')
        ops.push('/F1 10 Tf')
        ops.push(`54 ${cursorY} Td (${escapePdfText(line)}) Tj`)
        ops.push('ET')
        cursorY -= 14.5
      }
      cursorY -= 10
    }
  }

  // Footer line
  ops.push('0.88 0.91 0.94 RG 0.5 w')
  ops.push('54 56 m 558 56 l S')
  ops.push('0.45 0.51 0.60 rg')
  ops.push('BT')
  ops.push('/F1 8.5 Tf')
  ops.push(`54 42 Td (${escapePdfText(spec.footerNote)}) Tj`)
  ops.push('510 42 Td (Page 1 of 2) Tj')
  ops.push('ET')

  return ops.join('\n')
}

function buildPage2Stream(spec: SamplePdfSpec): string {
  const ops: string[] = []

  // Header
  ops.push('0.06 0.09 0.16 rg')
  ops.push('BT')
  ops.push('/F2 14 Tf')
  ops.push(`54 734 Td (${escapePdfText(spec.title)} - Execution) Tj`)
  ops.push('ET')

  ops.push('0.39 0.45 0.55 rg')
  ops.push('BT')
  ops.push('/F1 10 Tf')
  ops.push(
    '54 712 Td (IN WITNESS WHEREOF, the parties have executed this agreement electronically as of the dates below.) Tj',
  )
  ops.push('ET')

  // General terms continuation
  const clauses = [
    '5. Electronic Execution. The parties agree that this agreement may be executed by electronic signature, which shall be considered as an original signature for all purposes and shall have the same force and effect as an original ink signature.',
    '6. Audit Record. An immutable cryptographic audit trail recording consent, timestamps, and verification hashes is attached to the completed document upon execution by all signers.',
    '7. Entire Agreement. This document constitutes the entire understanding between the parties regarding the subject matter herein and supersedes all prior discussions.',
  ]

  let cursorY = 674
  ops.push('0.12 0.16 0.23 rg')
  for (const clause of clauses) {
    const lines = wrapLines(clause, 86)
    for (const line of lines) {
      ops.push('BT')
      ops.push('/F1 10 Tf')
      ops.push(`54 ${cursorY} Td (${escapePdfText(line)}) Tj`)
      ops.push('ET')
      cursorY -= 14.5
    }
    cursorY -= 12
  }

  // Two clean signature blocks corresponding to normalized field regions
  // Block 1 (top y around 0.48..0.68 of 792pt page -> pdf y 250..410)
  ops.push('0.88 0.91 0.94 RG 0.75 w')
  ops.push('54 318 504 162 re S')
  ops.push('0.06 0.09 0.16 rg')
  ops.push('BT')
  ops.push('/F2 10.5 Tf')
  ops.push('70 458 Td (FIRST SIGNER / CLIENT REPRESENTATIVE) Tj')
  ops.push('/F1 9 Tf')
  ops.push('0.45 0.51 0.60 rg')
  ops.push('70 434 Td (Signature) Tj')
  ops.push('360 434 Td (Date) Tj')
  ops.push('70 364 Td (Printed Name / Title) Tj')
  ops.push('360 364 Td (Initials) Tj')
  ops.push('ET')
  ops.push('0.80 0.84 0.89 RG 0.75 w')
  ops.push('70 384 m 330 384 l S')
  ops.push('360 384 m 534 384 l S')
  ops.push('70 330 m 330 330 l S')
  ops.push('360 330 m 470 330 l S')

  // Block 2 (pdf y 116..278)
  ops.push('0.88 0.91 0.94 RG 0.75 w')
  ops.push('54 128 504 162 re S')
  ops.push('0.06 0.09 0.16 rg')
  ops.push('BT')
  ops.push('/F2 10.5 Tf')
  ops.push('70 268 Td (SECOND SIGNER / PROVIDER REPRESENTATIVE) Tj')
  ops.push('/F1 9 Tf')
  ops.push('0.45 0.51 0.60 rg')
  ops.push('70 244 Td (Signature) Tj')
  ops.push('360 244 Td (Date) Tj')
  ops.push('70 174 Td (Printed Name / Title) Tj')
  ops.push('ET')
  ops.push('0.80 0.84 0.89 RG 0.75 w')
  ops.push('70 194 m 330 194 l S')
  ops.push('360 194 m 534 194 l S')
  ops.push('70 140 m 330 140 l S')

  // Footer
  ops.push('0.88 0.91 0.94 RG 0.5 w')
  ops.push('54 56 m 558 56 l S')
  ops.push('0.45 0.51 0.60 rg')
  ops.push('BT')
  ops.push('/F1 8.5 Tf')
  ops.push(`54 42 Td (${escapePdfText(spec.footerNote)}) Tj`)
  ops.push('510 42 Td (Page 2 of 2) Tj')
  ops.push('ET')

  return ops.join('\n')
}

export function generateSamplePdf(spec: SamplePdfSpec): Uint8Array {
  const encoder = new TextEncoder()
  const page1 = buildPage1Stream(spec)
  const page2 = buildPage2Stream(spec)

  const objects: string[] = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
    '2 0 obj\n<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>\nendobj\n',
    '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R /F2 6 0 R >> >> /Contents 7 0 R >>\nendobj\n',
    '4 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R /F2 6 0 R >> >> /Contents 8 0 R >>\nendobj\n',
    '5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n',
    '6 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n',
    `7 0 obj\n<< /Length ${encoder.encode(page1).length} >>\nstream\n${page1}\nendstream\nendobj\n`,
    `8 0 obj\n<< /Length ${encoder.encode(page2).length} >>\nstream\n${page2}\nendstream\nendobj\n`,
  ]

  const header = '%PDF-1.4\n'
  const parts: Uint8Array[] = [encoder.encode(header)]
  const offsets: number[] = [0]
  let currentOffset = parts[0]!.length

  for (const obj of objects) {
    offsets.push(currentOffset)
    const bytes = encoder.encode(obj)
    parts.push(bytes)
    currentOffset += bytes.length
  }

  const xrefStart = currentOffset
  let xref = `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`
  for (let i = 1; i < offsets.length; i++) {
    xref += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`
  }
  const trailer = `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefStart}\n%%EOF\n`
  parts.push(encoder.encode(xref + trailer))

  const totalLen = parts.reduce((sum, p) => sum + p.length, 0)
  const out = new Uint8Array(totalLen)
  let pos = 0
  for (const part of parts) {
    out.set(part, pos)
    pos += part.length
  }
  return out
}

export function generateCertificatePdf(
  title: string,
  documentHash: string,
  auditSummaryLines: string[],
): Uint8Array {
  return generateSamplePdf({
    title: 'Completion Certificate',
    subtitle: `VisiSign Tamper-Evident Audit Record - ${title}`,
    reference: `SHA-256 ${documentHash.slice(0, 24)}...`,
    parties: 'All designated signers completed electronic execution',
    bodyParagraphs: [
      `1. Document Fingerprint. Original and stamped document integrity verified via SHA-256 hash: ${documentHash}.`,
      ...auditSummaryLines.map((line, idx) => `${idx + 2}. Event. ${line}`),
    ],
    footerNote: 'VisiSign Completion Certificate - Append-Only Hash-Chained Record',
  })
}
