import React from 'react'
import { AlertTriangle, RefreshCw } from 'lucide-react'
import { Button } from './Button'

interface State {
  hasError: boolean
  message: string
}

export class ErrorBoundary extends React.Component<{ children: React.ReactNode }, State> {
  state: State = { hasError: false, message: '' }

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, message: error?.message || String(error) }
  }

  componentDidCatch(error: Error) {
    // eslint-disable-next-line no-console
    console.error('Page error:', error)
  }

  render() {
    if (!this.state.hasError) return this.props.children
    return (
      <div className="max-w-lg mx-auto my-16 bg-white border border-slate-200 rounded-2xl p-6 text-center shadow-xs space-y-4">
        <div className="w-11 h-11 rounded-xl bg-rose-50 text-rose-600 flex items-center justify-center mx-auto">
          <AlertTriangle className="w-5 h-5" />
        </div>
        <div>
          <h2 className="text-base font-semibold text-slate-900">页面出错了</h2>
          <p className="text-xs text-slate-500 mt-1">可以尝试刷新页面恢复。</p>
        </div>
        <Button variant="primary" icon={<RefreshCw className="w-4 h-4" />} onClick={() => window.location.reload()}>
          重新加载
        </Button>
        {this.state.message && (
          <details className="text-left text-xs text-slate-500 bg-slate-50 border border-slate-200 rounded-lg p-3">
            <summary className="cursor-pointer font-medium">查看错误详情</summary>
            <pre className="mt-2 whitespace-pre-wrap break-all font-mono text-[12.5px]">{this.state.message}</pre>
          </details>
        )}
      </div>
    )
  }
}
