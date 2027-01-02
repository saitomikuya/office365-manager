import React, { forwardRef, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { Check, ChevronDown } from 'lucide-react'
import { cn } from './cn'
import { positionSelect } from './selectPosition'

const FieldLabel = React.createContext<string | undefined>(undefined)
function useFieldLabel(ariaLabel?: string) {
  const id = React.useContext(FieldLabel)
  return ariaLabel ? undefined : id
}

export function Field({
  label,
  required,
  hint,
  error,
  htmlFor,
  className,
  children,
}: {
  label?: React.ReactNode
  required?: boolean
  hint?: React.ReactNode
  error?: React.ReactNode
  htmlFor?: string
  className?: string
  children: React.ReactNode
}) {
  const labelId = React.useId()
  return (
    <div className={cn('space-y-1 min-w-0', className)}>
      {label && (
        <label id={labelId} htmlFor={htmlFor} className="block text-[13.5px] font-medium text-slate-700">
          {label}
          {required && <span className="text-rose-500 ml-0.5">*</span>}
        </label>
      )}
      <FieldLabel.Provider value={label && !htmlFor ? labelId : undefined}>{children}</FieldLabel.Provider>
      {error ? (
        <p role="alert" className="text-xs text-rose-600 leading-snug">
          {error}
        </p>
      ) : hint ? (
        <p className="text-xs text-slate-500 leading-snug">{hint}</p>
      ) : null}
    </div>
  )
}

const inputBase =
  'w-full px-2.5 py-1.5 text-sm bg-white text-slate-900 border rounded-lg transition-colors placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/25 focus:border-blue-500 disabled:bg-slate-50 disabled:text-slate-400 disabled:cursor-not-allowed'

export interface InputProps extends React.InputHTMLAttributes<HTMLInputElement> {
  invalid?: boolean
}

export const Input = forwardRef<HTMLInputElement, InputProps>(({ invalid, className, ...rest }, ref) => (
  <input
    ref={ref}
    aria-labelledby={useFieldLabel(rest['aria-label'])}
    aria-invalid={invalid || undefined}
    className={cn(
      'h-9',
      inputBase,
      invalid ? 'border-rose-400 focus:border-rose-500 focus:ring-rose-500/20' : 'border-slate-200 hover:border-slate-300',
      className,
    )}
    {...rest}
  />
))
Input.displayName = 'Input'

interface ParsedOption {
  value: string
  label: React.ReactNode
  text: string
  hint: string
  disabled?: boolean
}

function nodeToText(node: React.ReactNode): string {
  if (node === null || node === undefined || typeof node === 'boolean') return ''
  if (typeof node === 'string' || typeof node === 'number') return String(node)
  if (Array.isArray(node)) return node.map(nodeToText).join('')
  if (React.isValidElement<{ children?: React.ReactNode }>(node)) return nodeToText(node.props.children)
  return ''
}

export function parseSelectOptions(children: React.ReactNode): ParsedOption[] {
  const out: ParsedOption[] = []
  const visit = (node: React.ReactNode) => {
    React.Children.forEach(node, (child) => {
      if (!React.isValidElement<any>(child)) return
      if (child.type === React.Fragment) {
        visit(child.props.children)
        return
      }
      if (child.type === 'option') {
        const text = nodeToText(child.props.children)
        const val = child.props.value !== undefined ? String(child.props.value) : text
        out.push({
          value: val,
          label: child.props.children,
          text,
          hint: child.props['data-search'] || '',
          disabled: Boolean(child.props.disabled),
        })
      } else if (child.type === 'optgroup') {
        visit(child.props.children)
      }
    })
  }
  visit(children)
  return out
}

export function rankSelectOptions(options: ParsedOption[], query: string) {
  const term = query.trim().toLowerCase()
  if (!term) return options
  // Rank exact identifiers before names, aliases and partial matches. Keep
  // the configured order within each group, including the automatic value.
  const ranked: ParsedOption[][] = [[], [], [], []]
  for (const option of options) {
    const key = option.value.trim().toLowerCase()
    const names = [option.text, ...option.hint.split('|')].map(s => s.trim().toLowerCase())
    if (key === term) ranked[0].push(option)
    else if (names.includes(term)) ranked[1].push(option)
    else if (key.startsWith(term) || names.some(s => s.startsWith(term))) ranked[2].push(option)
    else if (key.includes(term) || names.some(s => s.includes(term))) ranked[3].push(option)
  }
  return ranked.flat()
}

export interface SelectProps extends Omit<React.SelectHTMLAttributes<HTMLSelectElement>, 'children'> {
  invalid?: boolean
  children?: React.ReactNode
}

export const Select = forwardRef<HTMLButtonElement, SelectProps>(
  ({ invalid, className, children, value, defaultValue, onChange, disabled, title, id, name, required, ...rest }, ref) => {
    const fieldLabel = useFieldLabel(rest['aria-label'])
    const hasWidth = /(^|\s)(?:[a-z]+:)?w-/.test(className || '')
    const options = useMemo(() => parseSelectOptions(children), [children])
    const [internalValue, setInternalValue] = useState<string>(() =>
      defaultValue !== undefined ? String(defaultValue) : options[0]?.value ?? '',
    )
    const controlled = value !== undefined
    const currentValue = controlled ? String(value) : internalValue
    const selectedOption = options.find((o) => o.value === currentValue) || options[0]

    const listId = React.useId()
    const searchable = options.length > 12
    const [filter, setFilter] = useState('')
    const [limit, setLimit] = useState(60)
    const term = filter.trim().toLowerCase()
    const matches = useMemo(() => rankSelectOptions(options, term), [term, options])
    const [open, setOpen] = useState(false)
    const [focusIdx, setFocusIdx] = useState(-1)
    const [coords, setCoords] = useState<ReturnType<typeof positionSelect> | null>(null)

    const triggerRef = useRef<HTMLButtonElement>(null)
    const panelRef = useRef<HTMLDivElement>(null)

    const setRefs = useCallback(
      (el: HTMLButtonElement | null) => {
        ;(triggerRef as React.MutableRefObject<HTMLButtonElement | null>).current = el
        if (typeof ref === 'function') ref(el)
        else if (ref) (ref as React.MutableRefObject<HTMLButtonElement | null>).current = el
      },
      [ref],
    )

    const close = useCallback(() => {
      setOpen(false)
      setFocusIdx(-1)
      setFilter('')
      setLimit(60)
    }, [])

    const commitValue = useCallback(
      (nextVal: string) => {
        if (!controlled) setInternalValue(nextVal)
        close()
        triggerRef.current?.focus()
        if (onChange) {
          onChange({
            target: { value: nextVal, name: name || '' },
            currentTarget: { value: nextVal, name: name || '' },
          } as React.ChangeEvent<HTMLSelectElement>)
        }
      },
      [controlled, close, onChange, name],
    )

    useLayoutEffect(() => {
      if (!open) {
        setCoords(null)
        return
      }
      const viewport = window.visualViewport
      const measure = () => {
        const trigger = triggerRef.current
        const panel = panelRef.current
        if (!trigger || !panel) return
        const area = viewport ?? {
          offsetLeft: 0, offsetTop: 0, width: window.innerWidth, height: window.innerHeight,
        }
        setCoords(positionSelect(trigger.getBoundingClientRect(), area, {
          width: panel.offsetWidth,
          height: panel.scrollHeight + panel.offsetHeight - panel.clientHeight,
        }, searchable))
      }
      let frame = 0
      const schedule = () => {
        if (frame) return
        frame = requestAnimationFrame(() => { frame = 0; measure() })
      }
      const onScroll = (event: Event) => {
        const panel = panelRef.current
        if (event.target instanceof Node && panel?.contains(event.target)) return
        if (searchable && panel?.contains(document.activeElement)) schedule()
        else close()
      }

      measure()
      const observer = typeof ResizeObserver === 'function' ? new ResizeObserver(schedule) : null
      if (panelRef.current) observer?.observe(panelRef.current)
      window.addEventListener('resize', schedule)
      window.addEventListener('scroll', onScroll, true)
      viewport?.addEventListener('resize', schedule)
      viewport?.addEventListener('scroll', schedule)
      return () => {
        observer?.disconnect()
        window.removeEventListener('resize', schedule)
        window.removeEventListener('scroll', onScroll, true)
        viewport?.removeEventListener('resize', schedule)
        viewport?.removeEventListener('scroll', schedule)
        cancelAnimationFrame(frame)
      }
    }, [open, searchable, matches.length, close])

    const initial = term ? -1 : matches.findIndex(o => o.value === currentValue && !o.disabled)
    const start = initial >= 0 ? initial : matches.findIndex(o => !o.disabled)
    useLayoutEffect(() => {
      if (!open) return
      setFocusIdx(start)
      setLimit(Math.max(60, start + 1))
    }, [open, start, term])

    useLayoutEffect(() => {
      if (!open || focusIdx < 0) return
      if (focusIdx >= limit) { setLimit(focusIdx + 40); return }
      const option = document.getElementById(`${listId}-${focusIdx}`)
      const panel = panelRef.current
      if (!option || !panel) return
      if (option.offsetTop < panel.scrollTop + (searchable ? 52 : 0)) {
        panel.scrollTop = Math.max(0, option.offsetTop - (searchable ? 52 : 0))
      } else if (option.offsetTop + option.offsetHeight > panel.scrollTop + panel.clientHeight) {
        panel.scrollTop = option.offsetTop + option.offsetHeight - panel.clientHeight
      }
    }, [open, focusIdx, listId, limit, searchable, coords?.maxHeight])

    useEffect(() => {
      if (!open) { setFilter(''); return }
      const onPointerDown = (e: MouseEvent) => {
        const target = e.target as Node
        if (triggerRef.current?.contains(target) || panelRef.current?.contains(target)) return
        close()
      }
      const onKeyDown = (e: KeyboardEvent) => {
        if (e.isComposing || e.keyCode === 229) return
        if (e.key === 'Tab') {
          if (searchable) triggerRef.current?.focus()
          close()
          return
        }
        if (e.key === 'Escape') {
          e.preventDefault()
          e.stopPropagation()
          close()
          triggerRef.current?.focus()
          return
        }
        const actionable = matches.map((o, idx) => (!o.disabled ? idx : -1)).filter((i) => i >= 0)
        if (!actionable.length) {
          if (e.key === 'Enter') e.preventDefault()
          return
        }
        if (e.key === 'ArrowDown') {
          e.preventDefault()
          const cur = actionable.indexOf(focusIdx)
          setFocusIdx(actionable[(cur + 1) % actionable.length])
        } else if (e.key === 'ArrowUp') {
          e.preventDefault()
          const cur = actionable.indexOf(focusIdx)
          setFocusIdx(actionable[(cur - 1 + actionable.length) % actionable.length])
        } else if (!searchable && (e.key === 'Home' || e.key === 'End')) {
          e.preventDefault()
          setFocusIdx(actionable[e.key === 'Home' ? 0 : actionable.length - 1])
        } else if (e.key === 'Enter' || (!searchable && e.key === ' ')) {
          e.preventDefault()
          e.stopPropagation()
          const opt = matches[focusIdx]
          if (opt && !opt.disabled) commitValue(opt.value)
        }
      }
      window.addEventListener('mousedown', onPointerDown)
      window.addEventListener('keydown', onKeyDown)
      return () => {
        window.removeEventListener('mousedown', onPointerDown)
        window.removeEventListener('keydown', onKeyDown)
      }
    }, [open, close, matches, focusIdx, commitValue, searchable])

    const host =
      open && typeof document !== 'undefined'
        ? ([...document.querySelectorAll('dialog[open]')].pop() as HTMLElement | undefined) || document.body
        : null

    return (
      <>
        <button
          ref={setRefs}
          id={id}
          type="button"
          role="combobox"
          aria-haspopup="listbox"
          aria-controls={open ? listId : undefined}
          aria-activedescendant={open && !searchable && focusIdx >= 0 ? `${listId}-${focusIdx}` : undefined}
          aria-expanded={open}
          aria-required={required || undefined}
          aria-invalid={invalid || undefined}
          aria-label={rest['aria-label']}
          aria-labelledby={rest['aria-labelledby'] || fieldLabel}
          title={title || selectedOption?.text}
          disabled={disabled}
          onClick={(e) => {
            e.stopPropagation()
            if (disabled) return
            setOpen((v) => !v)
          }}
          onKeyDown={(e) => {
            if (!open && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
              e.preventDefault()
              e.stopPropagation()
              setOpen(true)
            }
          }}
          className={cn(
            'inline-flex items-center justify-between gap-2 text-left min-w-0 max-w-full h-9 px-2.5 text-sm bg-white text-slate-900 border rounded-lg transition-colors focus:outline-none focus:ring-2 focus:ring-blue-500/25 focus:border-blue-500 disabled:bg-slate-50 disabled:text-slate-400 disabled:cursor-not-allowed cursor-pointer',
            !hasWidth && 'w-full',
            invalid ? 'border-rose-400 focus:border-rose-500 focus:ring-rose-500/20' : 'border-slate-200 hover:border-slate-300',
            className,
          )}
        >
          <span className="truncate min-w-0 flex-1">{selectedOption ? selectedOption.label : ''}</span>
          <ChevronDown
            className={cn(
              'w-4 h-4 text-slate-400 shrink-0 transition-transform duration-150',
              open && 'rotate-180 text-blue-500',
            )}
          />
        </button>

        {open &&
          host &&
          createPortal(
            <div
              ref={panelRef}
              onScroll={event => {
                const node = event.currentTarget
                if (node.scrollHeight - node.clientHeight - node.scrollTop < 60 && limit < matches.length) {
                  setLimit(n => n + 40)
                }
              }}
              style={{ ...coords, opacity: coords ? 1 : 0 }}
              onClick={(e) => e.stopPropagation()}
              className="fixed z-[180] max-w-[min(360px,calc(100vw-1rem))] overflow-y-auto scrollbar-thin bg-white border border-slate-200 rounded-xl shadow-lg p-1"
            >
              {searchable && <div className="sticky top-0 z-10 p-1 bg-white">
                <input autoFocus type="search" role="combobox" aria-label="搜索选项" placeholder="搜索选项…"
                  autoComplete="off" value={filter} aria-controls={listId} aria-expanded
                  aria-activedescendant={focusIdx >= 0 ? `${listId}-${focusIdx}` : undefined}
                  onChange={e => { e.stopPropagation(); setFilter(e.target.value) }}
                  className="w-full px-2 rounded-lg text-sm border border-slate-200 bg-slate-50 text-slate-900" />
              </div>}
              {!matches.length && <p role="status" className="p-3 text-sm text-slate-500">没有匹配的选项</p>}
              <div id={listId} role="listbox" aria-label={rest['aria-label'] || '可选项目'}>
              {matches.slice(0, limit).map((opt, idx) => {
                const selected = opt.value === currentValue
                const focused = focusIdx === idx
                return (
                  <button
                    key={`${opt.value}-${idx}`}
                    type="button"
                    role="option"
                    id={`${listId}-${idx}`}
                    aria-setsize={matches.length}
                    aria-posinset={idx + 1}
                    tabIndex={-1}
                    title={opt.text}
                    aria-selected={selected}
                    disabled={opt.disabled}
                    onMouseMove={() => !opt.disabled && setFocusIdx(idx)}
                    onClick={() => {
                      if (opt.disabled) return
                      commitValue(opt.value)
                    }}
                    className={cn(
                      'w-full flex items-center justify-between gap-2 px-2.5 py-1.5 text-left text-sm rounded-lg transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed',
                      selected
                        ? 'bg-blue-50 text-blue-700 font-medium'
                        : focused
                          ? 'bg-slate-100 text-slate-900'
                          : 'text-slate-700 hover:bg-slate-100',
                    )}
                  >
                    <span className="truncate">{opt.label}</span>
                    {selected && <Check className="w-3.5 h-3.5 text-blue-600 shrink-0" />}
                  </button>
                )
              })}
              </div>
            </div>,
            host,
          )}
      </>
    )
  },
)
Select.displayName = 'Select'

export interface TextareaProps extends React.TextareaHTMLAttributes<HTMLTextAreaElement> {
  invalid?: boolean
}

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaProps>(({ invalid, className, ...rest }, ref) => (
  <textarea
    ref={ref}
    aria-labelledby={useFieldLabel(rest['aria-label'])}
    aria-invalid={invalid || undefined}
    className={cn(
      inputBase,
      'leading-relaxed',
      invalid ? 'border-rose-400 focus:border-rose-500 focus:ring-rose-500/20' : 'border-slate-200 hover:border-slate-300',
      className,
    )}
    {...rest}
  />
))
Textarea.displayName = 'Textarea'

export interface CheckboxProps extends Omit<React.InputHTMLAttributes<HTMLInputElement>, 'type'> {
  indeterminate?: boolean
  label?: React.ReactNode
}

export function Checkbox({ indeterminate, label, className, ...rest }: CheckboxProps) {
  const ref = useRef<HTMLInputElement>(null)
  useEffect(() => {
    if (ref.current) ref.current.indeterminate = Boolean(indeterminate)
  }, [indeterminate])

  const box = (
    <input
      ref={ref}
      type="checkbox"
      className={cn(
        'w-4 h-4 rounded border-slate-300 text-blue-600 accent-blue-600 focus:ring-2 focus:ring-blue-500/30 cursor-pointer disabled:cursor-not-allowed disabled:opacity-50',
        className,
      )}
      {...rest}
    />
  )
  if (!label) return box
  return (
    <label className={cn('inline-flex items-center gap-2 text-sm text-slate-700 cursor-pointer select-none', rest.disabled && 'opacity-60 cursor-not-allowed')}>
      {box}
      <span>{label}</span>
    </label>
  )
}

export interface RadioProps extends Omit<React.InputHTMLAttributes<HTMLInputElement>, 'type'> {
  label?: React.ReactNode
}

export function Radio({ label, className, ...rest }: RadioProps) {
  const radio = (
    <input
      type="radio"
      className={cn('w-[18px] h-[18px] text-blue-600 accent-blue-600 cursor-pointer disabled:cursor-not-allowed', className)}
      {...rest}
    />
  )
  if (!label) return radio
  return (
    <label className={cn('inline-flex items-center gap-2 text-sm text-slate-700 cursor-pointer select-none', rest.disabled && 'opacity-60 cursor-not-allowed')}>
      {radio}
      <span>{label}</span>
    </label>
  )
}
