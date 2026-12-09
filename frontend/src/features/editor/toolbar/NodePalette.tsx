import {
  NODE_CATEGORIES,
  NODE_DEFINITIONS,
  NODE_ICON_MAP,
  type NodeDefinition,
} from "@/lib/nodeDefinitions";
import { usePluginStore } from "@/stores/pluginStore";
import { CATEGORY_COLORS, type NodeCategory } from "@/types/flow";
import { Search } from "lucide-react";
import { useCallback, useState } from "react";

function PaletteNode({ def }: { def: NodeDefinition }) {
  const Icon = NODE_ICON_MAP[def.icon];
  const color = CATEGORY_COLORS[def.category];

  const onDragStart = useCallback(
    (e: React.DragEvent) => {
      e.dataTransfer.setData("application/z8run-node", def.type);
      e.dataTransfer.effectAllowed = "move";
    },
    [def.type],
  );

  return (
    <div
      draggable
      onDragStart={onDragStart}
      className="flex items-center gap-2.5 px-2.5 py-2 rounded-[4px] cursor-grab
        hover:bg-[#F5F7FA] transition-colors active:cursor-grabbing border border-transparent hover:border-[#E9EDF3]"
    >
      <div
        className="w-7 h-7 rounded-[4px] flex items-center justify-center flex-shrink-0"
        style={{ backgroundColor: `${color}18`, color }}
      >
        {Icon && <Icon size={14} />}
      </div>
      <div className="min-w-0">
        <div className="text-xs font-medium text-[#1A1C21] truncate">
          {def.label}
        </div>
        <div className="text-[10px] text-[#69707D] truncate">
          {def.description}
        </div>
      </div>
    </div>
  );
}

export function NodePalette() {
  const [search, setSearch] = useState("");
  const pluginDefinitions = usePluginStore((s) => s.definitions);
  const pluginStatus = usePluginStore((s) => s.status);
  const retryPlugins = usePluginStore((s) => s.load);

  const filtered = [...NODE_DEFINITIONS, ...pluginDefinitions].filter(
    (d) =>
      d.label.toLowerCase().includes(search.toLowerCase()) ||
      d.type.toLowerCase().includes(search.toLowerCase()) ||
      d.description.toLowerCase().includes(search.toLowerCase()),
  );

  const grouped = NODE_CATEGORIES.map((cat) => ({
    ...cat,
    nodes: filtered.filter((d) => d.category === cat.id),
  })).filter((g) => g.nodes.length > 0);

  return (
    <div className="w-[260px] bg-white border-r border-[#D3DAE6] flex flex-col h-full">
      {/* Header */}
      <div className="p-3 border-b border-[#E9EDF3]">
        <div className="flex items-center justify-between mb-2.5">
          <span className="text-xs font-semibold uppercase tracking-wider text-[#535966]">
            Node Palette
          </span>
          <span className="text-[11px] text-[#69707D] bg-[#F5F7FA] border border-[#E9EDF3] rounded-[4px] px-1.5 py-0.5">
            {filtered.length}
          </span>
        </div>
        <div className="relative">
          <Search
            size={14}
            className="absolute left-2.5 top-1/2 -translate-y-1/2 text-[#8A94A6]"
          />
          <input
            id="node-search"
            name="node-search"
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search nodes..."
            className="w-full bg-white border border-[#D3DAE6] rounded-[4px] pl-8 pr-3 py-1.5
              text-xs text-[#1A1C21] placeholder-[#8A94A6] focus:outline-none focus:border-[#006BB4]
              transition-colors"
          />
        </div>
      </div>

      {/* Node list */}
      <div className="flex-1 overflow-y-auto p-2 space-y-3">
        {grouped.map((group) => (
          <div key={group.id}>
            <div className="flex items-center gap-2 px-2 py-1 mb-1">
              <div
                className="w-2 h-2 rounded-full"
                style={{
                  backgroundColor: CATEGORY_COLORS[group.id as NodeCategory],
                }}
              />
              <span className="text-[10px] font-semibold text-[#535966] uppercase tracking-wider">
                {group.label}
              </span>
            </div>
            {group.nodes.map((def) => (
              <PaletteNode key={def.type} def={def} />
            ))}
          </div>
        ))}
        {grouped.length === 0 && (
          <div className="text-center text-xs text-[#69707D] py-8">
            No nodes found
          </div>
        )}
        {pluginStatus === "error" && (
          <div className="flex items-center justify-between gap-2 px-2 py-1.5 text-[10px] text-[#69707D]">
            <span>Plugins unavailable</span>
            <button
              type="button"
              onClick={() => void retryPlugins()}
              className="text-[#006BB4] hover:underline"
            >
              Retry
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
