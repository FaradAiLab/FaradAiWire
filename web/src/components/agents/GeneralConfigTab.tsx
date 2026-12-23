import React, { useState } from 'react'
import { ProtocolItem, ToolMetadata } from '../../types'
import { Input } from '../ui/Input'
import { Button } from '../ui/Button'
import { RefreshCw, Network, Wrench, X, FileCode, AlertTriangle } from 'lucide-react'
import { ProtocolSearchCombobox } from './ProtocolSearchCombobox'
import { QuickProtocolRegisterModal } from './QuickProtocolRegisterModal'
import { SchemaInspectorDrawer } from './SchemaInspectorDrawer'

export interface GeneralConfigTabProps {
  mode: 'create' | 'edit'
  agentName: string
  setAgentName: (name: string) => void
  description: string
  setDescription: (desc: string) => void
  routingMode: 'aggregated' | 'direct'
  setRoutingMode: (mode: 'aggregated' | 'direct') => void
  protocols: ProtocolItem[]
  selectedProtocols: string[]
  onToggleProtocol: (protoId: string) => void
  availableTools: ToolMetadata[]
  scopedTools: string[]
  onToggleToolScoping: (toolName: string) => void
  onSetScopedTools?: (tools: string[]) => void
  onDiscoverTools: () => void
  isDiscoveringTools: boolean
  allowStdio?: boolean
  onProtocolCreated?: (protocol: ProtocolItem) => void
}

const isToolAllowedByLayer1 = (tool: ToolMetadata, protocols: ProtocolItem[]): boolean => {
  const protoId = (tool.protocol_id || '').toLowerCase()
  const protoName = (tool.protocol_name || '').toLowerCase()
  const proto = protocols.find((p) => {
    const pId = (p.protocol_id || p.id || '').toLowerCase()
    const pName = (p.protocol_name || p.name || '').toLowerCase()
    return (protoId && (pId === protoId || pName === protoId)) || (protoName && (pId === protoName || pName === protoName))
  })
  if (!proto || !proto.allowed_tools || proto.allowed_tools.length === 0) {
    return false
  }
  const candidates = new Set<string>()
  const addCandidate = (val?: string) => {
    if (!val) return
    const lower = val.toLowerCase()
    candidates.add(lower)
    const idx = lower.indexOf('__')
    if (idx >= 0) {
      candidates.add(lower.slice(idx + 2))
    }
  }
  addCandidate(tool.raw_name)
  addCandidate(tool.name)
  addCandidate(tool.canonical_name)

  return proto.allowed_tools.some((entry) => {
    const trimmed = entry.trim().toLowerCase()
    if (!trimmed) return false
    if (candidates.has(trimmed)) return true
    const idx = trimmed.indexOf('__')
    if (idx >= 0 && candidates.has(trimmed.slice(idx + 2))) return true
    return false
  })
}

export const GeneralConfigTab: React.FC<GeneralConfigTabProps> = ({
  mode,
  agentName,
  setAgentName,
  description,
  setDescription,
  routingMode,
  setRoutingMode,
  protocols,
  selectedProtocols,
  onToggleProtocol,
  availableTools,
  scopedTools,
  onToggleToolScoping,
  onSetScopedTools,
  onDiscoverTools,
  isDiscoveringTools,
  allowStdio = true,
  onProtocolCreated,
}) => {
  const [isRegisterOpen, setIsRegisterOpen] = useState(false)
  const [inspectingTool, setInspectingTool] = useState<{
    name: string
    metadata?: ToolMetadata
  } | null>(null)

  const scopedToolsSet = new Set(scopedTools)

  return (
    <div className="space-y-5 text-xs">
      {/* Identity & Description */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <Input
          label="Profile Name"
          required
          placeholder="e.g. devops-assistant"
          value={agentName}
          disabled={mode === 'edit'}
          onChange={(e) => setAgentName(e.target.value)}
          helperText="Unique identifier matching URL pattern /sse/:profile."
          isMono
        />

        <Input
          label="Description"
          placeholder="e.g. Autonomous cloud operations profile"
          value={description}
          onChange={(e) => setDescription(e.target.value)}
        />
      </div>

      {/* Routing Mode */}
      <div>
        <label className="block font-semibold text-primary mb-1.5 font-sans">Routing Mode</label>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label
            className={`p-3 rounded-xl border cursor-pointer transition-all ${
              routingMode === 'aggregated'
                ? 'bg-accent/15 border-accent/40 text-accent font-semibold shadow-xs'
                : 'bg-canvas border-subtle text-muted hover:bg-subtle'
            }`}
          >
            <div className="flex items-center gap-2 mb-1">
              <input
                type="radio"
                name="routing"
                checked={routingMode === 'aggregated'}
                onChange={() => setRoutingMode('aggregated')}
                className="text-accent"
              />
              <span className="font-bold text-xs font-sans">Aggregated (Single Path)</span>
            </div>
            <p className="text-[10px] text-muted leading-relaxed font-sans">
              {'Unified endpoint `/sse/{profile}`. Tools namespaced as `protocol__tool`.'}
            </p>
          </label>

          <label
            className={`p-3 rounded-xl border cursor-pointer transition-all ${
              routingMode === 'direct'
                ? 'bg-accent/15 border-accent/40 text-accent font-semibold shadow-xs'
                : 'bg-canvas border-subtle text-muted hover:bg-subtle'
            }`}
          >
            <div className="flex items-center gap-2 mb-1">
              <input
                type="radio"
                name="routing"
                checked={routingMode === 'direct'}
                onChange={() => setRoutingMode('direct')}
                className="text-accent"
              />
              <span className="font-bold text-xs font-sans">Direct (Per-Protocol)</span>
            </div>
            <p className="text-[10px] text-muted leading-relaxed font-sans">
              {'Per-protocol paths `/sse/{profile}/{protocol}`. Raw tool names preserved.'}
            </p>
          </label>
        </div>
      </div>

      {/* MCP Tool Source Attachments */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <span className="font-semibold text-primary font-mono flex items-center gap-1.5">
            <Network className="w-4 h-4 text-accent" /> Attached MCP Protocols ({selectedProtocols.length})
          </span>
          <span className="text-[10px] text-muted font-mono">
            {protocols.length} available in catalog
          </span>
        </div>

        {/* Attached Protocol Cards List */}
        {selectedProtocols.length === 0 ? (
          <div className="p-3.5 text-center text-xs text-muted border border-dashed border-subtle rounded-xl font-mono bg-canvas">
            No MCP protocols attached to this agent yet. Attach from the catalog search below or register a new custom MCP.
          </div>
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            {selectedProtocols.map((pId) => {
              const proto = protocols.find((p) => (p.protocol_id || p.id || p.name) === pId)
              const displayName = proto?.name || pId
              const protoType = proto?.type || 'stdio'

              return (
                <div
                  key={pId}
                  className="flex items-center justify-between p-2.5 rounded-xl border border-accent/30 bg-accent/10 text-primary group shadow-xs transition-all"
                >
                  <div className="flex items-center gap-2 truncate mr-2">
                    <span className="w-2 h-2 rounded-full bg-accent animate-pulse shrink-0" />
                    <div className="truncate">
                      <div className="font-bold text-xs font-mono truncate text-accent">
                        {displayName}
                      </div>
                      <span className="text-[10px] text-muted font-mono block truncate">
                        {pId} • <span className="text-accent/80">{protoType}</span>
                      </span>
                    </div>
                  </div>

                  <button
                    type="button"
                    onClick={() => onToggleProtocol(pId)}
                    className="p-1 rounded-lg text-muted hover:text-rose-500 hover:bg-rose-50 dark:hover:bg-rose-950/20 transition-colors shrink-0"
                    title={`Detach "${displayName}" protocol`}
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>
              )
            })}
          </div>
        )}

        {/* Searchable Combobox & Quick Register Action */}
        <ProtocolSearchCombobox
          protocols={protocols}
          selectedProtocolIds={selectedProtocols}
          onSelectProtocol={(id) => onToggleProtocol(id)}
          onOpenRegisterModal={() => setIsRegisterOpen(true)}
        />
      </div>

      {/* Layer 2 Tool Scoping */}
      <div className="space-y-2 pt-2 border-t border-subtle">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <span className="font-semibold text-primary font-sans flex items-center gap-1.5">
              <Wrench className="w-4 h-4 text-emerald-500" /> Layer 2 Tool Scoping
            </span>
            <p className="text-[10px] text-muted font-sans">
              Default-deny: all tools start disabled. Tools must also be approved in the Protocol&apos;s Layer 1 Tool Whitelist.
            </p>
          </div>

          <div className="flex items-center gap-1.5">
            {availableTools.length > 0 && onSetScopedTools && (
              <>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => {
                    const allowedNames = availableTools
                      .filter((t) => isToolAllowedByLayer1(t, protocols))
                      .map((t) => (routingMode === 'direct' ? t.raw_name || t.name : t.canonical_name || t.name))
                    onSetScopedTools(Array.from(new Set(allowedNames)))
                  }}
                >
                  Select All Allowed
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => onSetScopedTools([])}
                >
                  Disable All
                </Button>
              </>
            )}
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={onDiscoverTools}
              disabled={isDiscoveringTools || selectedProtocols.length === 0}
              isLoading={isDiscoveringTools}
              icon={<RefreshCw className="w-3 h-3" />}
            >
              {isDiscoveringTools ? 'Querying...' : 'Query Tools'}
            </Button>
          </div>
        </div>

        {availableTools.some((t) => !isToolAllowedByLayer1(t, protocols)) && (
          <div className="p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/30 text-[11px] text-amber-700 dark:text-amber-300 flex items-start gap-2 font-sans">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5 text-amber-500" />
            <span>
              Some discovered tools are blocked at Layer 1. Approve them in the Protocol&apos;s Layer 1 Tool Whitelist before enabling them here.
            </span>
          </div>
        )}

        {availableTools.length === 0 ? (
          <div className="p-4 text-center text-xs text-muted border border-dashed border-subtle rounded-xl bg-canvas">
            Select protocols and click &quot;Query Tools&quot; to discover exposed MCP capabilities.
          </div>
        ) : (
          <div className="space-y-1.5 max-h-[420px] overflow-y-auto pr-1">
            {availableTools.map((t) => {
              const toolName =
                routingMode === 'direct'
                  ? t.raw_name || t.name
                  : t.canonical_name || t.name
              const isChecked = scopedToolsSet.has(toolName)
              const layer1Allowed = isToolAllowedByLayer1(t, protocols)
              const isDisabled = !layer1Allowed && !isChecked

              return (
                <div
                  key={toolName}
                  className={`flex items-center justify-between p-2 rounded-xl border text-xs font-mono group transition-colors shadow-xs ${
                    layer1Allowed
                      ? 'bg-canvas hover:bg-subtle border-subtle'
                      : 'bg-canvas/60 border-amber-500/25'
                  }`}
                >
                  <label
                    className={`flex items-center gap-2 truncate mr-2 ${
                      isDisabled ? 'cursor-not-allowed opacity-75' : 'cursor-pointer'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={isChecked}
                      disabled={isDisabled}
                      onChange={() => onToggleToolScoping(toolName)}
                      className="text-accent rounded bg-surface border-subtle disabled:opacity-50"
                    />
                    <span className="text-primary font-bold truncate">{toolName}</span>
                    {t.protocol_id && (
                      <span className="text-[9px] text-muted shrink-0">
                        ({t.protocol_id})
                      </span>
                    )}
                    {!layer1Allowed && (
                      <span className="px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-amber-700 dark:text-amber-300 text-[9px] font-sans font-semibold shrink-0">
                        Blocked in Layer 1
                      </span>
                    )}
                  </label>

                  <div className="flex items-center gap-2 shrink-0">
                    {t.description && (
                      <span className="text-[10px] text-muted truncate max-w-[200px] font-sans hidden sm:inline">
                        {t.description}
                      </span>
                    )}
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation()
                        setInspectingTool({ name: toolName, metadata: t })
                      }}
                      className="px-2 py-0.5 rounded bg-accent/15 border border-accent/30 text-accent hover:bg-accent/25 text-[10px] font-mono flex items-center gap-1 transition-colors"
                      title="Inspect & Pin Schema"
                    >
                      <FileCode className="w-3 h-3" />
                      <span>Schema</span>
                    </button>
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </div>

      {/* Inline Quick MCP Protocol Register Modal */}
      {isRegisterOpen && (
        <QuickProtocolRegisterModal
          isOpen={true}
          onClose={() => setIsRegisterOpen(false)}
          allowStdio={allowStdio}
          onSuccess={(newProto) => {
            if (onProtocolCreated) {
              onProtocolCreated(newProto)
            } else {
              onToggleProtocol(newProto.id)
            }
          }}
        />
      )}

      {/* Schema Inspector Drawer */}
      {inspectingTool && (
        <SchemaInspectorDrawer
          isOpen={true}
          onClose={() => setInspectingTool(null)}
          toolName={inspectingTool.name}
          toolMetadata={inspectingTool.metadata}
        />
      )}
    </div>
  )
}
