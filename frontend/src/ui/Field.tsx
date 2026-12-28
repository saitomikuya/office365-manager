import React, { forwardRef, useEffect, useRef } from 'react'
import { cn } from './cn'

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
  return (
    <div className={cn('space-y-1.5 min-w-0', className)}>
      {label && (
        <label htmlFor={htmlFor} className="block text-sm font-medium text-slate-700">
          {label}
          {required && <span className="text-rose-500 ml-0.5">*</span>}
        </label>
      )}
      {children}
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
  'w-full px-3 py-2 text-sm bg-white text-slate-900 border rounded-lg transition-colors placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/25 focus:border-blue-500 disabled:bg-slate-50 disabled:text-slate-400 disabled:cursor-not-allowed'

export interface InputProps extends React.InputHTMLAttributes<HTMLInputElement> {
  invalid?: boolean
}

export const Input = forwardRef<HTMLInputElement, InputProps>(({ invalid, className, ...rest }, ref) => (
  <input
    ref={ref}
    aria-invalid={invalid || undefined}
    className={cn(
      'h-10',
      inputBase,
      invalid ? 'border-rose-400 focus:border-rose-500 focus:ring-rose-500/20' : 'border-slate-200 hover:border-slate-300',
      className,
    )}
    {...rest}
  />
))
Input.displayName = 'Input'

export interface SelectProps extends React.SelectHTMLAttributes<HTMLSelectElement> {
  invalid?: boolean
}

export const Select = forwardRef<HTMLSelectElement, SelectProps>(({ invalid, className, children, ...rest }, ref) => {
  const hasWidth = /(^|\s)(?:[a-z]+:)?w-/.test(className || '')
  return (
    <select
      ref={ref}
      className={cn(
        'ui-select appearance-none truncate pr-8 min-w-0 max-w-full h-10 pl-2.5 py-1 text-sm bg-white text-slate-900 border rounded-lg transition-colors focus:outline-none focus:ring-2 focus:ring-blue-500/25 focus:border-blue-500 disabled:bg-slate-50 disabled:text-slate-400 disabled:cursor-not-allowed cursor-pointer',
        !hasWidth && 'w-full',
        invalid ? 'border-rose-400 focus:border-rose-500 focus:ring-rose-500/20' : 'border-slate-200 hover:border-slate-300',
        className,
      )}
      {...rest}
    >
      {children}
    </select>
  )
})
Select.displayName = 'Select'

export interface TextareaProps extends React.TextareaHTMLAttributes<HTMLTextAreaElement> {
  invalid?: boolean
}

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaProps>(({ invalid, className, ...rest }, ref) => (
  <textarea
    ref={ref}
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
        'w-[18px] h-[18px] rounded border-slate-300 text-blue-600 accent-blue-600 focus:ring-2 focus:ring-blue-500/30 cursor-pointer disabled:cursor-not-allowed disabled:opacity-50',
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
