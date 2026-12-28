import React, { forwardRef } from 'react'
import { Loader2 } from 'lucide-react'
import { cn } from './cn'

export type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger' | 'danger-soft'
export type ButtonSize = 'xs' | 'sm' | 'md'

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant
  size?: ButtonSize
  loading?: boolean
  icon?: React.ReactNode
}

const VARIANT_CLASSES: Record<ButtonVariant, string> = {
  primary:
    'primary-action bg-[var(--primary)] text-white border border-[var(--primary)] hover:bg-[var(--primary-hover)] hover:border-[var(--primary-hover)] shadow-xs disabled:opacity-50',
  secondary:
    'bg-surface text-slate-700 border border-slate-200 hover:bg-surface-2 hover:border-slate-300 shadow-xs disabled:opacity-50',
  ghost:
    'bg-transparent text-slate-600 border border-transparent hover:bg-slate-100 hover:text-slate-900 disabled:opacity-45',
  danger:
    'bg-[#d52548] text-white border border-[#d52548] hover:bg-[#b31b3b] shadow-xs disabled:opacity-50',
  'danger-soft':
    'bg-rose-50 text-rose-700 border border-rose-200 hover:bg-rose-100 hover:border-rose-300 disabled:opacity-50',
}

const SIZE_CLASSES: Record<ButtonSize, string> = {
  xs: 'h-9 px-3 text-xs gap-1.5 rounded-lg',
  sm: 'h-10 px-3.5 text-sm gap-2 rounded-[10px]',
  md: 'h-11 px-4 text-sm gap-2 rounded-[10px]',
}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(
  (
    {
      variant = 'secondary',
      size = 'md',
      loading = false,
      icon,
      type = 'button',
      disabled,
      className,
      children,
      ...rest
    },
    ref,
  ) => (
    <button
      ref={ref}
      type={type}
      disabled={disabled || loading}
      aria-busy={loading}
      className={cn(
        'inline-flex items-center justify-center font-medium whitespace-nowrap transition-all active:scale-[0.985] select-none cursor-pointer disabled:cursor-not-allowed disabled:active:scale-100',
        VARIANT_CLASSES[variant],
        SIZE_CLASSES[size],
        className,
      )}
      {...rest}
    >
      {loading ? <Loader2 className={size === 'sm' ? 'w-3.5 h-3.5 animate-spin' : 'w-4 h-4 animate-spin'} /> : icon}
      {children}
    </button>
  ),
)
Button.displayName = 'Button'

export interface IconButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  label: string
  variant?: 'ghost' | 'secondary' | 'danger-soft'
  size?: 'sm' | 'md'
  loading?: boolean
}

export const IconButton = forwardRef<HTMLButtonElement, IconButtonProps>(
  (
    { label, variant = 'ghost', size = 'md', loading = false, type = 'button', disabled, className, children, ...rest },
    ref,
  ) => (
    <button
      ref={ref}
      type={type}
      aria-label={label}
      title={label}
      disabled={disabled || loading}
      aria-busy={loading}
      className={cn(
        'inline-flex items-center justify-center transition-colors shrink-0 cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed',
        size === 'sm' ? 'w-9 h-9 rounded-lg' : 'w-10 h-10 rounded-[10px]',
        variant === 'ghost' && 'text-slate-500 hover:bg-slate-100 hover:text-slate-900',
        variant === 'secondary' &&
          'bg-surface text-slate-600 border border-slate-200 hover:bg-surface-2 hover:border-slate-300 shadow-xs',
        variant === 'danger-soft' && 'text-rose-600 hover:bg-rose-50 hover:text-rose-700',
        className,
      )}
      {...rest}
    >
      {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : children}
    </button>
  ),
)
IconButton.displayName = 'IconButton'
