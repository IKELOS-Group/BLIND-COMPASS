export const pillClass = 'inline-flex max-w-full items-center gap-1 rounded-full border px-2 py-0.5 text-xs [overflow-wrap:anywhere]'
const muted = 'border-line bg-elevated text-muted'
const invalid = 'border-bad bg-bad/10 text-bad'

export function ScopePills({ value, options, empty, emptyBadge }: {
  value: string[] | null
  options?: string[]
  empty: string
  emptyBadge?: boolean
}) {
  if (!value?.length) return <span class={emptyBadge ? `${pillClass} ${muted}` : 'text-muted text-xs'}>{empty}</span>
  return (
    <span class="flex min-w-0 flex-wrap items-center gap-1">
      {[...new Set(value)].map((name) => {
        const bad = options !== undefined && !options.includes(name)
        return (
          <span key={name} class={`${pillClass} font-mono ${bad ? invalid : muted}`} title={bad ? 'Unconfigured name' : undefined}>
            {name || '(blank)'}
          </span>
        )
      })}
    </span>
  )
}

export function PillPicker({ label, all, value, options, onChange }: {
  label: string
  all: 'All views' | 'All listeners'
  value: string[] | null
  options: string[]
  onChange: (values: string[]) => void
}) {
  const values = value ?? []
  const selected = 'border-accent bg-accent/15 text-accent font-medium'
  const button = `${pillClass} touch min-h-7 hover:border-accent`
  const remove = (name: string) => onChange(values.filter((v) => v !== name))
  return (
    <fieldset class="min-w-0">
      <legend class="text-muted mb-1">{label}</legend>
      <div class="flex flex-wrap gap-1.5">
        <button type="button" class={`${button} ${values.length === 0 ? selected : muted}`} aria-pressed={values.length === 0} onClick={() => onChange([])}>
          {all}
        </button>
        {[...new Set(options)].map((name) => {
          const pressed = values.includes(name)
          return (
            <button
              key={name}
              type="button"
              class={`${button} font-mono ${pressed ? selected : muted}`}
              aria-pressed={pressed}
              onClick={() => pressed ? remove(name) : onChange([...values, name])}
            >
              {name}
            </button>
          )
        })}
        {[...new Set(values)].filter((name) => !options.includes(name)).map((name) => (
          <button
            key={name}
            type="button"
            class={`${button} font-mono ${invalid}`}
            title="Unconfigured name — click to remove"
            aria-label={`Remove unconfigured name ${name || '(blank)'}`}
            onClick={() => remove(name)}
          >
            {name || '(blank)'} <span aria-hidden="true">✕</span>
          </button>
        ))}
      </div>
    </fieldset>
  )
}
