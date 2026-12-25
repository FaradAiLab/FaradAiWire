import React, { useEffect, useMemo, useRef, useState } from 'react'
import {
  Upload,
  Link2,
  BookOpen,
  Copy,
  Check,
  ChevronDown,
  ChevronRight,
  AlertTriangle,
  ShieldCheck,
  ShieldX,
  Info,
  FileCode2,
  Archive,
  X,
} from 'lucide-react'
import {
  api,
  ProbeError,
  type SkillAuditInlineFile,
  type SkillAuditRuleCatalogResponse,
  type SkillAuditRunReport,
  type SkillAuditSkillReport,
} from '../../api'
import { RuleCatalogDrawer } from './RuleCatalogDrawer'

type InputMode = 'file' | 'url'
type FailOnLevel = 'info' | 'warning' | 'high' | 'critical'

const VERDICT_META: Record<
  SkillAuditRunReport['verdict'],
  { label: string; tone: string; Icon: React.FC<{ className?: string }> }
> = {
  PASSED: {
    label: 'PASSED',
    tone: 'bg-emerald-50 text-emerald-800 border-emerald-200 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-500/30',
    Icon: ShieldCheck,
  },
  PASSED_PARTIAL: {
    label: 'PASSED_PARTIAL',
    tone: 'bg-amber-50 text-amber-800 border-amber-200 dark:bg-amber-500/15 dark:text-amber-300 dark:border-amber-500/30',
    Icon: AlertTriangle,
  },
  FAILED: {
    label: 'FAILED',
    tone: 'bg-rose-50 text-rose-800 border-rose-200 dark:bg-rose-500/15 dark:text-rose-300 dark:border-rose-500/30',
    Icon: ShieldX,
  },
  INCOMPLETE: {
    label: 'INCOMPLETE',
    tone: 'bg-amber-50 text-amber-800 border-amber-200 dark:bg-amber-500/15 dark:text-amber-300 dark:border-amber-500/30',
    Icon: AlertTriangle,
  },
  ERROR: {
    label: 'ERROR',
    tone: 'bg-slate-100 text-slate-800 border-slate-300 dark:bg-slate-800 dark:text-slate-200 dark:border-white/15',
    Icon: Info,
  },
}

const FILE_STATUS_STYLE: Record<string, string> = {
  clean: 'text-emerald-700 bg-emerald-50 border-emerald-200 dark:text-emerald-300 dark:bg-emerald-500/10 dark:border-emerald-500/25',
  warning: 'text-amber-700 bg-amber-50 border-amber-200 dark:text-amber-300 dark:bg-amber-500/10 dark:border-amber-500/25',
  flagged: 'text-rose-700 bg-rose-50 border-rose-200 dark:text-rose-300 dark:bg-rose-500/10 dark:border-rose-500/25',
  truncated: 'text-orange-700 bg-orange-50 border-orange-200 dark:text-orange-300 dark:bg-orange-500/10 dark:border-orange-500/25',
}

const SEVERITY_BADGE: Record<string, string> = {
  CRITICAL: 'text-rose-700 bg-rose-50 border-rose-200 dark:text-rose-300 dark:bg-rose-500/15 dark:border-rose-500/30',
  HIGH: 'text-orange-700 bg-orange-50 border-orange-200 dark:text-orange-300 dark:bg-orange-500/15 dark:border-orange-500/30',
  WARNING: 'text-amber-700 bg-amber-50 border-amber-200 dark:text-amber-300 dark:bg-amber-500/15 dark:border-amber-500/30',
  INFO: 'text-sky-700 bg-sky-50 border-sky-200 dark:text-sky-300 dark:bg-sky-500/15 dark:border-sky-500/30',
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

export const SkillAuditTab: React.FC = () => {
  const [mode, setMode] = useState<InputMode>('file')
  const [catalog, setCatalog] = useState<SkillAuditRuleCatalogResponse | null>(null)
  const [catalogError, setCatalogError] = useState<string | null>(null)
  const [drawerOpen, setDrawerOpen] = useState(false)

  const [failOn, setFailOn] = useState<FailOnLevel>('high')
  const [disabledRules, setDisabledRules] = useState<string[]>([])

  const [selectedFiles, setSelectedFiles] = useState<File[]>([])
  const [isDragging, setIsDragging] = useState(false)
  const [repoURL, setRepoURL] = useState('')
  const fileInputRef = useRef<HTMLInputElement | null>(null)

  const [isScanning, setIsScanning] = useState(false)
  const [scanError, setScanError] = useState<{ code?: string; message: string; retryAfter?: number } | null>(null)
  const [report, setReport] = useState<SkillAuditRunReport | null>(null)
  const [jsonExpanded, setJsonExpanded] = useState(false)
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    const controller = new AbortController()
    api
      .getSkillAuditRules(controller.signal)
      .then((res) => {
        setCatalog(res)
        setCatalogError(null)
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return
        setCatalogError(err instanceof Error ? err.message : 'Could not load rule catalog')
      })
    return () => controller.abort()
  }, [])

  const remoteGitAvailable = catalog?.capabilities?.remote_git ?? false

  const severityCounts = useMemo(() => {
    const counts = { CRITICAL: 0, HIGH: 0, WARNING: 0, INFO: 0 }
    if (!report) return counts
    for (const target of report.targets) {
      for (const sk of target.skills) {
        for (const iss of sk.issues) {
          const sev = iss.severity.toUpperCase() as keyof typeof counts
          if (sev in counts) counts[sev] += 1
        }
      }
    }
    return counts
  }, [report])

  const totalScannedFiles = useMemo(() => {
    if (!report) return 0
    return report.targets.reduce((acc, t) => acc + t.scanned_files_count, 0)
  }, [report])

  const anyIssuesTruncated = useMemo(() => {
    if (!report) return false
    return report.targets.some((t) => t.issues_truncated || t.skills.some((s) => s.issues_truncated))
  }, [report])

  const handleFilesPicked = (files: FileList | File[]) => {
    const arr = Array.from(files)
    if (arr.length === 0) return
    setScanError(null)
    setSelectedFiles(arr)
  }

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault()
    setIsDragging(false)
    if (e.dataTransfer.files?.length) {
      handleFilesPicked(e.dataTransfer.files)
    }
  }

  const handleRunScan = async () => {
    setScanError(null)
    setIsScanning(true)
    try {
      if (mode === 'url') {
        const trimmed = repoURL.trim()
        if (!trimmed) {
          setScanError({ message: 'Enter an http:// or https:// repository URL to scan.' })
          return
        }
        const res = await api.postSkillAuditJSON({
          url: trimmed,
          fail_on: failOn,
          disabled_rules: disabledRules,
        })
        setReport(res)
        return
      }

      if (selectedFiles.length === 0) {
        setScanError({ message: 'Select a .zip archive or one or more source files to scan.' })
        return
      }

      // Detect .zip strictly by filename extension (not browser-reported MIME type).
      const zipFiles = selectedFiles.filter((f) => f.name.toLowerCase().endsWith('.zip'))
      if (zipFiles.length > 0) {
        if (selectedFiles.length > 1) {
          setScanError({ message: 'Upload one .zip archive at a time, or select plain source files without a .zip.' })
          return
        }
        const res = await api.postSkillAuditArchive(zipFiles[0], {
          failOn,
          disableRules: disabledRules,
        })
        setReport(res)
        return
      }

      const inlineFiles: SkillAuditInlineFile[] = await Promise.all(
        selectedFiles.map(async (f) => ({
          path: f.name.replace(/[/\\]/g, '_'),
          content: await f.text(),
        }))
      )
      const res = await api.postSkillAuditJSON({
        files: inlineFiles,
        fail_on: failOn,
        disabled_rules: disabledRules,
      })
      setReport(res)
    } catch (err: unknown) {
      if (err instanceof ProbeError) {
        setScanError({
          code: err.errorCode,
          message: err.message,
          retryAfter: err.retryAfterSec,
        })
      } else {
        setScanError({ message: err instanceof Error ? err.message : 'Skill audit failed.' })
      }
    } finally {
      setIsScanning(false)
    }
  }

  const handleToggleRule = (ruleId: string) => {
    setDisabledRules((prev) => (prev.includes(ruleId) ? prev.filter((id) => id !== ruleId) : [...prev, ruleId]))
  }

  const handleCopyJSON = async () => {
    if (!report) return
    try {
      await navigator.clipboard.writeText(JSON.stringify(report, null, 2))
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1800)
    } catch {
      // Clipboard API may be unavailable on non-HTTPS origins.
    }
  }

  const verdictInfo = report ? VERDICT_META[report.verdict] ?? VERDICT_META.ERROR : null

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-gray-900 dark:text-gray-100">Skill Audit</h1>
          <p className="text-sm text-gray-600 dark:text-gray-400 mt-1 max-w-2xl">
            Inspect agent skill packages, source files, or remote repositories against FaradAiWire&apos;s static ruleset before installation. Uploaded payloads are scanned in an ephemeral sandbox and never persisted.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setDrawerOpen(true)}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-gray-200 dark:border-white/10 bg-white dark:bg-slate-900 text-xs font-medium text-gray-800 dark:text-gray-200 hover:bg-gray-50 dark:hover:bg-slate-800 transition-colors"
        >
          <BookOpen className="w-4 h-4 text-cyan-600 dark:text-cyan-400" />
          <span>Rule catalog</span>
          {catalog && (
            <span className="font-mono text-[11px] text-gray-500 dark:text-gray-400">
              {catalog.active_rules.length - disabledRules.length}/{catalog.active_rules.length}
            </span>
          )}
        </button>
      </div>

      {/* Primary submission stage */}
      <section className="rounded-2xl border border-gray-200 dark:border-white/10 bg-white dark:bg-slate-900/70 overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 border-b border-gray-200 dark:border-white/10 bg-gray-50/70 dark:bg-slate-950/40">
          <div className="inline-flex rounded-lg border border-gray-200 dark:border-white/10 p-0.5 bg-white dark:bg-slate-900">
            <button
              type="button"
              onClick={() => {
                setMode('file')
                setScanError(null)
              }}
              className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md text-xs font-medium transition-colors ${
                mode === 'file'
                  ? 'bg-cyan-50 text-cyan-800 border border-cyan-200 dark:bg-cyan-500/15 dark:text-cyan-300 dark:border-cyan-500/30'
                  : 'text-gray-600 dark:text-gray-400 border border-transparent hover:text-gray-900 dark:hover:text-white'
              }`}
            >
              <Upload className="w-3.5 h-3.5" />
              <span>File / Zip</span>
            </button>
            <button
              type="button"
              disabled={!remoteGitAvailable}
              onClick={() => {
                if (remoteGitAvailable) {
                  setMode('url')
                  setScanError(null)
                }
              }}
              title={
                remoteGitAvailable
                  ? 'Scan an http:// or https:// Git repository'
                  : 'git is unavailable in this minimal container image'
              }
              className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md text-xs font-medium transition-colors border border-transparent ${
                !remoteGitAvailable
                  ? 'text-gray-400 dark:text-gray-600 cursor-not-allowed'
                  : mode === 'url'
                  ? 'bg-cyan-50 text-cyan-800 border-cyan-200 dark:bg-cyan-500/15 dark:text-cyan-300 dark:border-cyan-500/30'
                  : 'text-gray-600 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white'
              }`}
            >
              <Link2 className="w-3.5 h-3.5" />
              <span>URL</span>
              {!remoteGitAvailable && (
                <span className="text-[10px] px-1.5 py-0.5 rounded bg-gray-200/80 dark:bg-white/10 text-gray-600 dark:text-gray-400">
                  No git
                </span>
              )}
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <label className="inline-flex items-center gap-2 text-xs text-gray-600 dark:text-gray-400">
              <span>Fail on</span>
              <select
                value={failOn}
                onChange={(e) => setFailOn(e.target.value as FailOnLevel)}
                className="rounded-md border border-gray-200 dark:border-white/10 bg-white dark:bg-slate-900 px-2 py-1 text-xs font-medium text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-cyan-500"
              >
                <option value="critical">critical</option>
                <option value="high">high</option>
                <option value="warning">warning</option>
                <option value="info">info</option>
              </select>
            </label>
            {disabledRules.length > 0 && (
              <span className="text-xs px-2 py-1 rounded-md border border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/15 dark:text-amber-300">
                {disabledRules.length} rule{disabledRules.length === 1 ? '' : 's'} disabled
              </span>
            )}
          </div>
        </div>

        <div className="p-6 space-y-4">
          {!remoteGitAvailable && (
            <div className="flex items-start gap-2.5 px-3.5 py-2.5 rounded-lg border border-sky-200 bg-sky-50/70 text-sky-900 dark:border-sky-500/25 dark:bg-sky-500/10 dark:text-sky-200 text-xs">
              <Info className="w-4 h-4 shrink-0 mt-0.5" />
              <span>
                Remote URL scanning is disabled because <code className="font-mono">git</code> is not installed in this minimal container image. Upload an unencrypted <code className="font-mono">.zip</code> archive or plain source files instead.
              </span>
            </div>
          )}

          {catalogError && (
            <div className="px-3.5 py-2.5 rounded-lg border border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-200 text-xs">
              Rule catalog failed to load: {catalogError}
            </div>
          )}

          {mode === 'file' ? (
            <div
              onDragOver={(e) => {
                e.preventDefault()
                setIsDragging(true)
              }}
              onDragLeave={() => setIsDragging(false)}
              onDrop={handleDrop}
              className={`rounded-xl border-2 border-dashed p-8 text-center transition-colors ${
                isDragging
                  ? 'border-cyan-500 bg-cyan-50/60 dark:bg-cyan-500/10'
                  : 'border-gray-300 dark:border-white/15 bg-gray-50/50 dark:bg-slate-950/30'
              }`}
            >
              <input
                ref={fileInputRef}
                type="file"
                multiple
                className="hidden"
                onChange={(e) => {
                  if (e.target.files) handleFilesPicked(e.target.files)
                }}
              />
              <div className="mx-auto w-11 h-11 rounded-xl bg-white dark:bg-slate-900 border border-gray-200 dark:border-white/10 flex items-center justify-center mb-3">
                {selectedFiles.some((f) => f.name.toLowerCase().endsWith('.zip')) ? (
                  <Archive className="w-5 h-5 text-cyan-600 dark:text-cyan-400" />
                ) : (
                  <FileCode2 className="w-5 h-5 text-cyan-600 dark:text-cyan-400" />
                )}
              </div>
              <p className="text-sm font-medium text-gray-900 dark:text-gray-100">
                Drop a skill <code className="font-mono text-xs">.zip</code> archive or source files here
              </p>
              <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">
                Unencrypted archives up to 10 MiB compressed (25 MiB expanded, 500 entries). Nested archives inside a skill are flagged, never unpacked.
              </p>
              <div className="mt-4 flex flex-wrap items-center justify-center gap-2.5">
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="px-4 py-2 rounded-lg border border-gray-300 dark:border-white/15 bg-white dark:bg-slate-900 text-xs font-medium text-gray-900 dark:text-gray-100 hover:bg-gray-50 dark:hover:bg-slate-800"
                >
                  Choose files
                </button>
                <button
                  type="button"
                  disabled={isScanning || selectedFiles.length === 0}
                  onClick={handleRunScan}
                  className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-700 disabled:opacity-50 disabled:cursor-not-allowed text-xs font-medium text-white transition-colors"
                >
                  {isScanning
                    ? 'Scanning...'
                    : selectedFiles.some((f) => f.name.toLowerCase().endsWith('.zip'))
                    ? 'Scan archive'
                    : 'Scan files'}
                </button>
                {selectedFiles.length > 0 && (
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedFiles([])
                      if (fileInputRef.current) fileInputRef.current.value = ''
                    }}
                    className="inline-flex items-center gap-1 px-2.5 py-2 text-xs text-gray-500 hover:text-gray-800 dark:text-gray-400 dark:hover:text-white"
                  >
                    <X className="w-3.5 h-3.5" />
                    <span>Clear</span>
                  </button>
                )}
              </div>

              {selectedFiles.length > 0 && (
                <div className="mt-4 flex flex-wrap justify-center gap-2">
                  {selectedFiles.map((f) => (
                    <span
                      key={`${f.name}-${f.size}`}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-gray-200 dark:border-white/10 bg-white dark:bg-slate-900 text-[11px] font-mono text-gray-700 dark:text-gray-300"
                    >
                      <span>{f.name}</span>
                      <span className="text-gray-400">{formatBytes(f.size)}</span>
                    </span>
                  ))}
                </div>
              )}
            </div>
          ) : (
            <div className="flex flex-wrap gap-2.5">
              <input
                type="url"
                value={repoURL}
                onChange={(e) => setRepoURL(e.target.value)}
                placeholder="https://github.com/org/repo/tree/main/skills/my-skill"
                className="flex-1 min-w-[260px] px-3.5 py-2.5 rounded-lg border border-gray-300 dark:border-white/15 bg-white dark:bg-slate-950 text-sm font-mono text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-cyan-500"
              />
              <button
                type="button"
                disabled={isScanning || !repoURL.trim()}
                onClick={handleRunScan}
                className="px-5 py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-700 disabled:opacity-50 text-xs font-medium text-white transition-colors"
              >
                {isScanning ? 'Scanning...' : 'Scan URL'}
              </button>
            </div>
          )}

          {scanError && (
            <div className="rounded-lg border border-rose-200 bg-rose-50 dark:border-rose-500/30 dark:bg-rose-500/10 p-3.5 text-xs text-rose-800 dark:text-rose-200 space-y-1">
              <div className="flex items-center gap-2 font-medium">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>{scanError.code || 'Scan error'}</span>
                {scanError.retryAfter !== undefined && (
                  <span className="font-mono text-[11px] opacity-80">Retry after {scanError.retryAfter}s</span>
                )}
              </div>
              <p>{scanError.message}</p>
              {scanError.code === 'ENCRYPTED_ARCHIVE_UNSUPPORTED' && (
                <p className="text-[11px] opacity-90 pt-1">
                  Password-protected outer archives are rejected over HTTP. Decrypt the sample on the caller side and upload an unencrypted <code className="font-mono">.zip</code> or plain source files.
                </p>
              )}
            </div>
          )}
        </div>
      </section>

      {/* 4-Block Report Output */}
      {report && verdictInfo && (
        <div className="space-y-5">
          {/* Block 1: Verdict summary banner */}
          <section className="rounded-2xl border border-gray-200 dark:border-white/10 bg-white dark:bg-slate-900/70 p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="flex items-center gap-3">
                <span className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-sm font-semibold font-mono ${verdictInfo.tone}`}>
                  <verdictInfo.Icon className="w-4 h-4" />
                  <span>{verdictInfo.label}</span>
                </span>
                <div className="text-xs text-gray-600 dark:text-gray-400">
                  <span className="font-mono text-gray-900 dark:text-gray-100">{totalScannedFiles}</span> files scanned
                  <span className="mx-2 text-gray-300 dark:text-white/20">/</span>
                  <span className="font-mono text-gray-900 dark:text-gray-100">{report.summary.issues_total}</span> findings
                  <span className="mx-2 text-gray-300 dark:text-white/20">/</span>
                  <span className="font-mono text-gray-900 dark:text-gray-100">{report.duration_ms} ms</span>
                </div>
              </div>
              <div className="flex items-center gap-2">
                {(['CRITICAL', 'HIGH', 'WARNING', 'INFO'] as const).map((sev) => (
                  <span key={sev} className={`text-[11px] font-mono px-2 py-0.5 rounded border ${SEVERITY_BADGE[sev]}`}>
                    {sev} {severityCounts[sev]}
                  </span>
                ))}
              </div>
            </div>

            {totalScannedFiles === 0 && (
              <div className="px-3.5 py-2 rounded-lg border border-amber-200 bg-amber-50 dark:border-amber-500/30 dark:bg-amber-500/10 text-xs text-amber-800 dark:text-amber-200">
                Zero supported files were scanned in this target. Verify the archive contains readable manifests or source files.
              </div>
            )}

            {anyIssuesTruncated && (
              <div className="px-3.5 py-2 rounded-lg border border-orange-200 bg-orange-50 dark:border-orange-500/30 dark:bg-orange-500/10 text-xs text-orange-800 dark:text-orange-200">
                Additional findings beyond the per-file (100) or per-target (500) cap were truncated. Severity evaluation continued fail-closed; review the raw target locally for complete coverage.
              </div>
            )}

            <p className="text-[11px] text-gray-500 dark:text-gray-400 border-t border-gray-100 dark:border-white/5 pt-3">
              {report.disclaimer}
            </p>
          </section>

          {/* Block 2: Skill-clustered cards */}
          <div className="space-y-4">
            {report.targets.map((target, tIdx) => (
              <div key={`${target.target}-${tIdx}`} className="space-y-4">
                {target.error && (
                  <div className="rounded-xl border border-rose-200 bg-rose-50 dark:border-rose-500/30 dark:bg-rose-500/10 p-4 text-xs text-rose-800 dark:text-rose-200">
                    <div className="font-medium font-mono mb-1">{target.target}</div>
                    <pre className="whitespace-pre-wrap break-words font-mono">{target.error}</pre>
                  </div>
                )}

                {target.skills.map((skill, sIdx) => (
                  <SkillClusterCard key={`${skill.name}-${sIdx}`} skill={skill} />
                ))}

                {target.skipped_lockfiles && target.skipped_lockfiles.length > 0 && (
                  <div className="text-xs text-gray-500 dark:text-gray-400 px-1">
                    Skipped lockfiles: <span className="font-mono">{target.skipped_lockfiles.join(', ')}</span>
                  </div>
                )}
              </div>
            ))}
          </div>

          {/* Block 3: Collapsible raw v2.0 JSON */}
          <section className="rounded-2xl border border-gray-200 dark:border-white/10 bg-white dark:bg-slate-900/70 overflow-hidden">
            <div className="flex items-center justify-between px-5 py-3 border-b border-gray-100 dark:border-white/5">
              <button
                type="button"
                onClick={() => setJsonExpanded((v) => !v)}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-gray-800 dark:text-gray-200"
              >
                {jsonExpanded ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
                <span>Raw report JSON (schema v{report.schema_version})</span>
              </button>
              <button
                type="button"
                onClick={handleCopyJSON}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-gray-200 dark:border-white/10 text-xs text-gray-700 dark:text-gray-300 hover:bg-gray-50 dark:hover:bg-slate-800"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copied ? 'Copied' : 'Copy JSON'}</span>
              </button>
            </div>
            {jsonExpanded && (
              <pre className="p-4 text-[11px] font-mono text-gray-800 dark:text-gray-200 bg-gray-50 dark:bg-slate-950 overflow-x-auto max-h-[420px]">
                <code>{JSON.stringify(report, null, 2)}</code>
              </pre>
            )}
          </section>
        </div>
      )}

      <RuleCatalogDrawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        catalog={catalog}
        disabledRules={disabledRules}
        onToggleRule={handleToggleRule}
        onResetDisabled={() => setDisabledRules([])}
      />
    </div>
  )
}

const SkillClusterCard: React.FC<{ skill: SkillAuditSkillReport }> = ({ skill }) => {
  const verdict = VERDICT_META[skill.verdict] ?? VERDICT_META.ERROR
  return (
    <section className="rounded-2xl border border-gray-200 dark:border-white/10 bg-white dark:bg-slate-900/70 overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 border-b border-gray-200 dark:border-white/10">
        <div>
          <h3 className="text-sm font-semibold font-mono text-gray-900 dark:text-gray-100">{skill.name}</h3>
          {skill.manifest && (
            <p className="text-[11px] font-mono text-gray-500 dark:text-gray-400">{skill.manifest}</p>
          )}
        </div>
        <div className="flex items-center gap-2">
          <span className="text-xs text-gray-500 dark:text-gray-400 font-mono">
            {skill.scanned_files_count} scanned / {skill.issues.length} findings
          </span>
          <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[11px] font-mono font-medium ${verdict.tone}`}>
            {verdict.label}
          </span>
        </div>
      </div>

      {/* Inspected files table */}
      {skill.scanned_files.length > 0 && (
        <div className="overflow-x-auto border-b border-gray-100 dark:border-white/5">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-gray-50/70 dark:bg-slate-950/40 text-gray-500 dark:text-gray-400 border-b border-gray-100 dark:border-white/5">
                <th className="py-2 px-5 font-medium">File</th>
                <th className="py-2 px-3 font-medium">Language</th>
                <th className="py-2 px-3 font-medium text-right">Size</th>
                <th className="py-2 px-3 font-medium text-right">Lines</th>
                <th className="py-2 px-5 font-medium text-right">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-100 dark:divide-white/5">
              {skill.scanned_files.map((sf) => (
                <tr key={sf.path}>
                  <td className="py-2 px-5 font-mono text-gray-900 dark:text-gray-100 break-all">{sf.path}</td>
                  <td className="py-2 px-3 text-gray-600 dark:text-gray-400">{sf.language}</td>
                  <td className="py-2 px-3 font-mono text-right text-gray-600 dark:text-gray-400">{formatBytes(sf.bytes)}</td>
                  <td className="py-2 px-3 font-mono text-right text-gray-600 dark:text-gray-400">{sf.lines}</td>
                  <td className="py-2 px-5 text-right">
                    <span className={`inline-block text-[10px] font-mono px-1.5 py-0.5 rounded border ${FILE_STATUS_STYLE[sf.status] ?? FILE_STATUS_STYLE.clean}`}>
                      {sf.status}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Findings list */}
      <div className="p-5 space-y-3">
        {skill.issues.length === 0 ? (
          <p className="text-xs text-gray-500 dark:text-gray-400">No findings matched the active ruleset in this cluster.</p>
        ) : (
          skill.issues.map((iss, idx) => (
            <div key={`${iss.rule_id}-${iss.file_path}-${iss.line_num}-${idx}`} className="rounded-xl border border-gray-200 dark:border-white/10 p-3.5 space-y-2 bg-gray-50/40 dark:bg-slate-950/30">
              <div className="flex flex-wrap items-center gap-2">
                <span className={`text-[10px] font-mono px-1.5 py-0.5 rounded border font-medium ${SEVERITY_BADGE[iss.severity.toUpperCase()] ?? SEVERITY_BADGE.INFO}`}>
                  {iss.severity}
                </span>
                {iss.rule_id && <span className="text-[11px] font-mono text-cyan-700 dark:text-cyan-400">{iss.rule_id}</span>}
                <span className="text-[11px] text-gray-500 dark:text-gray-400">{iss.category}</span>
                <span className="text-[11px] font-mono text-gray-600 dark:text-gray-300 ml-auto">
                  {iss.file_path}:{iss.line_num}
                  {iss.end_line_num && iss.end_line_num > iss.line_num ? `-${iss.end_line_num}` : ''}
                </span>
              </div>
              <p className="text-xs text-gray-800 dark:text-gray-200">{iss.reason}</p>
              {iss.code && (
                <pre className="p-2.5 rounded-lg bg-white dark:bg-slate-950 border border-gray-200 dark:border-white/10 text-[11px] font-mono text-gray-800 dark:text-gray-200 overflow-x-auto whitespace-pre-wrap break-all">
                  <code>{iss.code}</code>
                </pre>
              )}
            </div>
          ))
        )}

        {skill.unscanned_files.length > 0 && (
          <div className="pt-2 border-t border-gray-100 dark:border-white/5 space-y-1">
            <p className="text-xs font-medium text-amber-800 dark:text-amber-300">Unscanned files</p>
            {skill.unscanned_files.map((uf) => (
              <div key={`${uf.file_path}-${uf.reason}`} className="text-[11px] font-mono text-gray-600 dark:text-gray-400">
                {uf.file_path} ({uf.reason})
              </div>
            ))}
          </div>
        )}
      </div>
    </section>
  )
}
