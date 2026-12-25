import React, { useState, useCallback, useEffect, useRef } from 'react'
import { Lock, KeyRound, Eye, EyeOff, Terminal, Copy, Check, AlertTriangle, Shield } from 'lucide-react'
import { api, ProbeError } from '../api'
import { Button } from './ui/Button'

export interface AuthGateModalProps {
  isOpen: boolean
  onAuthenticated: () => void
}

export const AuthGateModal: React.FC<AuthGateModalProps> = ({ isOpen, onAuthenticated }) => {
  const [token, setToken] = useState('')
  const [showToken, setShowToken] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [retryAfterSec, setRetryAfterSec] = useState<number>(0)
  const [envMode, setEnvMode] = useState<'docker' | 'local'>(() => {
    if (typeof window !== 'undefined') {
      const host = window.location.hostname.toLowerCase()
      if (host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]') {
        return 'local'
      }
    }
    return 'docker'
  })
  const [copied, setCopied] = useState(false)
  const copyTimerRef = useRef<number | null>(null)

  const clearCopyTimer = useCallback(() => {
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current)
      copyTimerRef.current = null
    }
  }, [])

  useEffect(() => {
    return () => clearCopyTimer()
  }, [clearCopyTimer])

  useEffect(() => {
    if (retryAfterSec <= 0) return
    const timer = window.setInterval(() => {
      setRetryAfterSec((prev) => (prev <= 1 ? 0 : prev - 1))
    }, 1000)
    return () => window.clearInterval(timer)
  }, [retryAfterSec])

  const rawPort = typeof window !== 'undefined' ? window.location.port : ''
  const parsedPort = /^\d{1,5}$/.test(rawPort) ? Number(rawPort) : 0
  const customPort = parsedPort >= 1 && parsedPort <= 65535 && parsedPort !== 19415 ? String(parsedPort) : ''
  const dockerCmd = customPort
    ? `docker exec faradaiwire faradaiwire token --port ${customPort}`
    : 'docker exec faradaiwire faradaiwire token'
  const localCmd = 'faradaiwire token'
  const activeCmd = envMode === 'docker' ? dockerCmd : localCmd

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    const clean = token.trim()
    if (!clean) {
      setError('Admin API Key is required.')
      return
    }

    try {
      setSubmitting(true)
      setError(null)
      setRetryAfterSec(0)
      await api.loginAdminSession(clean)
      setToken('')
      onAuthenticated()
    } catch (err: unknown) {
      if (err instanceof ProbeError && err.retryAfterSec && err.retryAfterSec > 0) {
        setRetryAfterSec(err.retryAfterSec)
      }
      const msg = err instanceof Error ? err.message : String(err)
      setError(msg || 'Authentication failed. Ensure you are using an Admin-role API key.')
    } finally {
      setSubmitting(false)
    }
  }

  const handleCopyCmd = useCallback(async () => {
    let ok = false
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      try {
        await navigator.clipboard.writeText(activeCmd)
        ok = true
      } catch {
        ok = false
      }
    }
    if (!ok && typeof document !== 'undefined') {
      try {
        const textarea = document.createElement('textarea')
        textarea.value = activeCmd
        textarea.setAttribute('readonly', '')
        textarea.style.position = 'fixed'
        textarea.style.opacity = '0'
        document.body.appendChild(textarea)
        textarea.select()
        ok = document.execCommand('copy')
        document.body.removeChild(textarea)
      } catch {
        ok = false
      }
    }
    if (!ok) {
      setCopied(false)
      return
    }
    clearCopyTimer()
    setCopied(true)
    copyTimerRef.current = window.setTimeout(() => {
      setCopied(false)
      copyTimerRef.current = null
    }, 1800)
  }, [activeCmd, clearCopyTimer])

  if (!isOpen) return null

  return (
    <div
      className="fixed inset-0 z-[100] flex items-center justify-center p-4 bg-black/75 backdrop-blur-md"
      role="dialog"
      aria-modal="true"
      aria-labelledby="auth-gate-title"
    >
      <div className="w-full max-w-lg p-6 rounded-2xl bg-surface border border-subtle shadow-2xl space-y-5">
        <div className="flex items-start gap-3 pb-3 border-b border-subtle">
          <div className="w-10 h-10 rounded-xl bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center shrink-0 text-cyan-400">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <h2 id="auth-gate-title" className="text-base font-bold text-primary font-mono">
              Admin Console Locked
            </h2>
            <p className="text-xs text-muted mt-0.5 leading-relaxed">
              This gateway requires an Admin Bootstrap Master Key (non-loopback, containerized, or opt-in loopback auth) to establish an{' '}
              <code className="font-mono text-[11px] text-primary">HttpOnly</code> session cookie.
            </p>
          </div>
        </div>

        {/* Step 1: Prominent Bootstrap Master Key Recovery */}
        <div className="p-4 rounded-xl bg-cyan-500/5 border border-cyan-500/30 space-y-3">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <div className="flex items-center gap-2">
              <span className="w-5 h-5 rounded-full bg-cyan-500/20 border border-cyan-500/40 text-cyan-400 text-[11px] font-bold font-mono flex items-center justify-center shrink-0">
                1
              </span>
              <span className="text-xs font-bold text-primary font-mono flex items-center gap-1.5">
                <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                Get your Bootstrap Master Key
              </span>
            </div>

            <div
              className="inline-flex rounded-lg bg-canvas border border-subtle p-0.5 text-[11px] font-mono"
              role="tablist"
              aria-label="Deployment environment"
            >
              <button
                type="button"
                role="tab"
                aria-selected={envMode === 'docker'}
                onClick={() => {
                  clearCopyTimer()
                  setEnvMode('docker')
                  setCopied(false)
                }}
                className={`px-2.5 py-1 rounded-md transition-colors ${
                  envMode === 'docker'
                    ? 'bg-cyan-500/20 text-cyan-300 font-semibold'
                    : 'text-muted hover:text-primary'
                }`}
              >
                Docker
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={envMode === 'local'}
                onClick={() => {
                  clearCopyTimer()
                  setEnvMode('local')
                  setCopied(false)
                }}
                className={`px-2.5 py-1 rounded-md transition-colors ${
                  envMode === 'local'
                    ? 'bg-cyan-500/20 text-cyan-300 font-semibold'
                    : 'text-muted hover:text-primary'
                }`}
              >
                Local CLI
              </button>
            </div>
          </div>

          <div className="bg-[#0F172A] border border-[#1E293B] rounded-lg p-2.5 flex items-center gap-2">
            <code className="flex-1 text-xs font-mono text-cyan-300 overflow-x-auto whitespace-nowrap select-all">
              {activeCmd}
            </code>
            <button
              type="button"
              onClick={handleCopyCmd}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/30 text-cyan-300 text-[11px] font-mono font-semibold shrink-0 transition-colors"
              aria-label="Copy token command"
            >
              {copied ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                  <span className="text-emerald-300">Copied!</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  <span>Copy</span>
                </>
              )}
            </button>
          </div>

          {envMode === 'docker' && (
            <p className="text-[11px] text-muted leading-relaxed">
              Using a custom container name? Replace <code className="text-primary font-mono">faradaiwire</code> with your container name from <code className="text-primary font-mono">docker ps</code>.
            </p>
          )}
        </div>

        {/* Step 2: Paste Key or Use Magic Link */}
        <form onSubmit={handleSubmit} className="space-y-4">
          {(error || retryAfterSec > 0) && (
            <div
              role="alert"
              aria-live="assertive"
              aria-atomic="true"
              className="p-3 rounded-xl bg-rose-50 dark:bg-rose-950/40 border border-rose-300 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-xs flex items-start gap-2"
            >
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <div className="space-y-1">
                {error && <span>{error}</span>}
                {retryAfterSec > 0 && (
                  <p className="font-mono text-[11px]">
                    Locked out — please wait {retryAfterSec}s before trying again.
                  </p>
                )}
              </div>
            </div>
          )}

          <div>
            <label htmlFor="admin-bootstrap-token" className="flex items-center gap-2 text-xs font-semibold text-primary mb-2 font-mono">
              <span className="w-5 h-5 rounded-full bg-surface-elevated border border-subtle text-primary text-[11px] font-bold flex items-center justify-center shrink-0">
                2
              </span>
              <span>Paste the key below (or open the Magic Link)</span>
            </label>
            <div className="relative">
              <KeyRound className="w-4 h-4 text-muted absolute left-3 top-2.5" />
              <input
                id="admin-bootstrap-token"
                type={showToken ? 'text' : 'password'}
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder="faw_live_..."
                autoComplete="current-password"
                autoFocus
                className="w-full pl-9 pr-10 py-2 rounded-xl bg-canvas border border-subtle text-xs font-mono text-primary placeholder:text-muted focus:outline-none focus:ring-2 focus:ring-accent-primary"
              />
              <button
                type="button"
                onClick={() => setShowToken((v) => !v)}
                className="absolute right-2.5 top-2 p-1 text-muted hover:text-primary transition-colors"
                aria-label={showToken ? 'Hide API key' : 'Show API key'}
              >
                {showToken ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
              </button>
            </div>
          </div>

          <Button
            type="submit"
            variant="primary"
            size="md"
            isLoading={submitting}
            disabled={submitting || !token.trim()}
            icon={<Lock className="w-4 h-4" />}
            className="w-full justify-center"
          >
            {submitting ? 'Verifying Key...' : 'Unlock Admin Console'}
          </Button>
        </form>
      </div>
    </div>
  )
}
