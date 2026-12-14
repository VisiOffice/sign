export function BrandMark({
  name = 'VisiSign',
  logoDataUrl = null,
}: {
  name?: string
  logoDataUrl?: string | null
}) {
  return (
    <span className="inline-flex items-center gap-2.5 select-none">
      {logoDataUrl ? (
        <img
          src={logoDataUrl}
          alt={name}
          className="h-7 w-7 rounded-lg object-contain border border-[var(--border-default)] bg-white"
        />
      ) : (
        <span
          className="inline-flex h-7 w-7 items-center justify-center rounded-lg text-white shadow-[var(--shadow-sm)]"
          style={{ backgroundColor: 'var(--brand)' }}
          aria-hidden="true"
        >
          <svg viewBox="0 0 24 24" className="h-4 w-4" fill="none">
            <path
              d="M5 14C7.2 9.5 9 7.5 10.3 7.5C11.6 7.5 9.8 14.5 11.6 14.5C13 14.5 14.8 10 16 10C17 10 17 13 18.8 13"
              stroke="currentColor"
              strokeWidth="2.2"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
            <path
              d="M5 18.2H19"
              stroke="currentColor"
              strokeOpacity="0.65"
              strokeWidth="1.8"
              strokeLinecap="round"
            />
          </svg>
        </span>
      )}
      <span className="text-sm font-semibold tracking-tight text-[var(--text-primary)]">
        {name}
      </span>
    </span>
  )
}
