import { useEffect, useState } from 'preact/hooks'
import { Moon, Sun } from './icons'
import { chooseTheme, loadTheme, otherTheme, themeEvent } from './logic/theme'

export function useTheme() {
  const [theme, setTheme] = useState(loadTheme)
  useEffect(() => {
    const change = () => setTheme(loadTheme())
    addEventListener(themeEvent, change)
    return () => removeEventListener(themeEvent, change)
  }, [])
  return [theme, chooseTheme] as const
}

export function ThemeToggle({ class: cls = '' }: { class?: string }) {
  const [theme, choose] = useTheme()
  const next = otherTheme(theme)
  const label = `Switch to ${next} theme`
  return (
    <button type="button" class={`text-muted hover:text-fg hover:bg-surface flex size-11 shrink-0 items-center justify-center rounded-md ${cls}`} aria-label={label} title={label} onClick={() => choose(next)}>
      {next === 'light' ? <Sun /> : <Moon />}
    </button>
  )
}
