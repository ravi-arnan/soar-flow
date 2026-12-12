import { NODE_ICON_MAP } from "@/lib/nodeDefinitions";
import { useUIStore } from "@/stores/uiStore";
import type { Z8NodeData } from "@/types/flow";
import { CATEGORY_COLORS, PORT_COLORS } from "@/types/flow";
import { WuiIcon } from "@/components/ui/WuiIcon";
import { Handle, type NodeProps, Position, useReactFlow } from "@xyflow/react";
import { memo, useCallback } from "react";

const STATUS_STYLES: Record<string, string> = {
  idle: "border-[#D3DAE6]",
  running:
    "border-[#006BB4] shadow-[0_0_0_2px_rgba(0,107,180,0.18)] animate-pulse",
  success: "border-[#017D73] shadow-[0_0_0_2px_rgba(1,125,115,0.16)]",
  error: "border-[#BD271E] shadow-[0_0_0_2px_rgba(189,39,30,0.16)]",
  disabled: "border-[#E9EDF3] opacity-55",
};

/*
 * Layout (px):
 *  Header  40px  |  Type label 22px  |  Port rows 22px each  |  Pad 6px
 *  Handle top = 40 + 22 + i*22 + 11
 */
const HEADER_H = 40;
const TYPE_H = 22;
const ROW_H = 22;
const PAD_BOTTOM = 6;

function getPortColor(portId: string, portType: string): string {
  if (portId === "error" || portId === "reject") return "#EF4444";
  return (PORT_COLORS as Record<string, string>)[portType] ?? "#94A3B8";
}

function Z8NodeComponent({ id, data, selected }: NodeProps) {
  try {
    const nodeData = data as unknown as Z8NodeData;
    const openConfigPanel = useUIStore((s) => s.openConfigPanel);
    const { deleteElements } = useReactFlow();

    const icon = nodeData?.icon ?? "Code";
    const category = nodeData?.category ?? "process";
    const label = nodeData?.label ?? nodeData?.type ?? "Node";

    const Icon = NODE_ICON_MAP[icon];
    const categoryColor =
      (CATEGORY_COLORS as Record<string, string>)[category] ?? "#6366f1";
    const status = nodeData?.status ?? "idle";
    const statusStyle = STATUS_STYLES[status] || STATUS_STYLES.idle;

    // Defensive: ensure arrays
    const inputs = Array.isArray(nodeData?.inputs) ? nodeData.inputs : [];
    const outputs = Array.isArray(nodeData?.outputs) ? nodeData.outputs : [];
    const maxPorts = Math.max(inputs.length, outputs.length);

    const handleDelete = useCallback(
      (e: React.MouseEvent) => {
        e.stopPropagation();
        deleteElements({ nodes: [{ id }] });
      },
      [id, deleteElements],
    );

    return (
      <div
        className={`
          relative bg-white rounded-[4px] border min-w-[190px] cursor-pointer
          shadow-[0_1px_3px_rgba(0,0,0,0.06)] transition-all duration-150 group/node
          ${statusStyle}
          ${selected ? "ring-2 ring-[#006BB4] ring-offset-1 ring-offset-[#FAFBFD]" : ""}
        `}
        onDoubleClick={() => openConfigPanel(id)}
      >
        {/* Delete button */}
        <button
          type="button"
          onClick={handleDelete}
          className="absolute -top-2 -right-2 w-5 h-5 rounded-full bg-[#BD271E] hover:bg-[#9E1F18]
            flex items-center justify-center opacity-0 group-hover/node:opacity-100
            transition-opacity z-10 shadow-sm"
        >
          <WuiIcon type="cross" size={12} className="text-white" />
        </button>

        {/* Header */}
        <div
          className="flex items-center gap-2 px-3 rounded-t-[3px] border-b border-[#E9EDF3]"
          style={{ height: HEADER_H, backgroundColor: `${categoryColor}12` }}
        >
          <div
            className="w-6 h-6 rounded-[4px] flex items-center justify-center shrink-0"
            style={{
              backgroundColor: `${categoryColor}22`,
              color: categoryColor,
            }}
          >
            {Icon ? <Icon size={14} /> : null}
          </div>
          <span className="text-xs font-semibold text-[#1A1C21] truncate">
            {label}
          </span>
        </div>

        {/* Body */}
        <div style={{ paddingBottom: PAD_BOTTOM }}>
          {/* Type label */}
          <div className="px-3 flex items-center" style={{ height: TYPE_H }}>
            <span className="text-[10px] text-[#69707D] font-mono">
              {nodeData?.type ?? "node"}
            </span>
          </div>

          {/* Port rows */}
          {Array.from({ length: maxPorts }, (_, i) => {
            const inp = inputs[i];
            const out = outputs[i];
            return (
              <div
                key={inp?.id ?? out?.id ?? `port-${i}`}
                className="flex items-center justify-between px-3 gap-4"
                style={{ height: ROW_H }}
              >
                <span
                  className="text-[9px] font-mono font-medium truncate"
                  style={{
                    color: inp ? getPortColor(inp.id, inp.type) : "transparent",
                  }}
                >
                  {inp?.name ?? ""}
                </span>
                <span
                  className="text-[9px] font-mono font-medium truncate text-right"
                  style={{
                    color: out ? getPortColor(out.id, out.type) : "transparent",
                  }}
                >
                  {out?.name ?? ""}
                </span>
              </div>
            );
          })}
        </div>

        {/* Input handles */}
        {inputs.map((port, i) => (
          <Handle
            key={`in-${port.id}`}
            type="target"
            position={Position.Left}
            id={port.id}
            title={port.name}
            style={{
              top: HEADER_H + TYPE_H + i * ROW_H + ROW_H / 2,
              background: getPortColor(port.id, port.type),
              width: 10,
              height: 10,
              border: "2px solid #FFFFFF",
            }}
          />
        ))}

        {/* Output handles */}
        {outputs.map((port, i) => (
          <Handle
            key={`out-${port.id}`}
            type="source"
            position={Position.Right}
            id={port.id}
            title={port.name}
            style={{
              top: HEADER_H + TYPE_H + i * ROW_H + ROW_H / 2,
              background: getPortColor(port.id, port.type),
              width: 10,
              height: 10,
              border: "2px solid #FFFFFF",
            }}
          />
        ))}
      </div>
    );
  } catch (err) {
    // Fallback: render a basic box so the node doesn't disappear
    return (
      <div className="bg-white rounded-[4px] border-2 border-[#BD271E] p-3 min-w-[140px]">
        <span className="text-xs text-[#BD271E]">Error rendering node</span>
        <Handle
          type="target"
          position={Position.Left}
          id="input"
          style={{
            top: "50%",
            background: "#98A2B3",
            width: 10,
            height: 10,
            border: "2px solid #FFFFFF",
          }}
        />
        <Handle
          type="source"
          position={Position.Right}
          id="output"
          style={{
            top: "50%",
            background: "#98A2B3",
            width: 10,
            height: 10,
            border: "2px solid #FFFFFF",
          }}
        />
      </div>
    );
  }
}

export const Z8Node = memo(Z8NodeComponent);
