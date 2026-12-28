import type { JSX } from 'preact'

const icon = (d: string, size = 20) => (): JSX.Element => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d={d} />
  </svg>
)

/** The Blind Compass mark: an azimuth ring with cardinal ticks around a diamond needle. */
export const Compass = ({ size = 20 }: { size?: number }): JSX.Element => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" class="shrink-0">
    <circle cx="12" cy="12" r="9.5" />
    <path d="M12 2.5v2.5M12 19v2.5M2.5 12H5M19 12h2.5" />
    <path d="M16 8l-2.6 5.400L8 16l2.6-5.400z" />
    <path d="M16 8l-2.6 5.400-2.800-2.800z" fill="currentColor" />
  </svg>
)
export const Gauge = icon('M3.5 17a9 9 0 1 1 17 0M12 14l4-4')
export const Lines = icon('M4 6h16M4 12h16M4 18h10')
export const Search = icon('M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.35-4.35')
export const Block = icon('M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM5.6 5.6l12.8 12.8')
export const House = icon('M4 11l8-7 8 7M6 10v10h12V10M10 20v-5h4v5')
export const Route = icon('M4 7h13l-3-3M17 7l-3 3M20 17H7l3-3M7 17l3 3')
export const Gear = icon('M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.6l2.1 2.1M16.3 16.3l2.1 2.1M18.4 5.6l-2.1 2.1M7.7 16.3l-2.1 2.1')
export const Exit = icon('M10 4H5v16h5M14 8l4 4-4 4M18 12H9')
export const Menu = icon('M4 6h16M4 12h16M4 18h16')
export const Close = icon('M6 6l12 12M18 6L6 18')
export const ChevronRight = icon('M9 6l6 6-6 6', 16)
export const ChevronDown = icon('M6 9l6 6 6-6', 16)
export const PanelLeftClose = icon('M4 5h16v14H4zM9 5v14M16 9l-3 3 3 3')
export const PanelLeftOpen = icon('M4 5h16v14H4zM9 5v14M13 9l3 3-3 3')
export const Sun = icon('M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM12 3v2M12 19v2M3 12h2M19 12h2M5.6 5.6L7 7M17 17l1.4 1.4M18.4 5.6L17 7M7 17l-1.4 1.4')
export const Moon = icon('M20 14.5A8 8 0 0 1 9.5 4 8 8 0 1 0 20 14.5z')
export const Copy = icon('M9 9h11v11H9zM5 15H4V4h11v1', 16)
