// The console is dark unless the operator chose light on this browser.
export type Theme = 'dark' | 'light'
export const themeKey = 'bc.theme'
export const themeEvent = 'theme-changed'

export const parseTheme = (value: string | null | undefined): Theme => (value === 'light' ? 'light' : 'dark')
export const otherTheme = (theme: Theme): Theme => (theme === 'dark' ? 'light' : 'dark')

type Store = Pick<Storage, 'getItem' | 'setItem'>
const browserStore = (): Store | undefined => {
  try { return globalThis.localStorage } catch { return undefined }
}

export function loadTheme(store: Store | undefined = browserStore()): Theme {
  try { return parseTheme(store?.getItem(themeKey)) } catch { return 'dark' }
}

interface ThemeDocument {
  documentElement: { dataset: Record<string, string | undefined> }
  querySelector: (selector: string) => { setAttribute: (name: string, value: string) => void } | null
}

export function applyTheme(theme: Theme, doc: ThemeDocument = document) {
  doc.documentElement.dataset.theme = theme
  doc.querySelector('meta[name="color-scheme"]')?.setAttribute('content', theme)
}

export function chooseTheme(theme: Theme, store: Store | undefined = browserStore()) {
  try { store?.setItem(themeKey, theme) } catch { /* Storage can be unavailable; the choice lasts for this page. */ }
  applyTheme(theme)
  dispatchEvent(new Event(themeEvent))
}
