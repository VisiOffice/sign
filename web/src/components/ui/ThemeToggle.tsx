import { Monitor, Moon, Sun } from 'lucide-react'
import { useTheme, type ThemeMode } from '@/lib/theme'

const ORDER: ThemeMode[] = ['light', 'dark', 'system']

export function ThemeToggle() {
  const { mode, setMode } = useTheme()
  const next = ORDER[(ORDER.indexOf(mode) + 1) % ORDER.length]!
  const label =
    mode === 'light'
      ? 'Light theme (switch to dark)'
      : mode === 'dark'
        ? 'Dark theme (switch to system)'
        : 'System theme (switch to light)'

  return (
    <button
      type="button"
      onClick={() => setMode(next)}
      title={label}
      aria-label={label}
      className="inline-flex h-8 w-8 items-center justify-center rounded-lg text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] transition-colors cursor-pointer"
    >
      {mode === 'light' && <Sun className="h-4 w-4" />}
      {mode === 'dark' && <Moon className="h-4 w-4" />}
      {mode === 'system' && <Monitor className="h-4 w-4" />}
    </button>
  )
}
