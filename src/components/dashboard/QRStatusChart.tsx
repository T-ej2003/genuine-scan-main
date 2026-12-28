import React from 'react';
import { PieChart, Pie, Cell, ResponsiveContainer, Legend, Tooltip } from 'recharts';
import { cn } from '@/lib/utils';

interface QRStatusChartProps {
  data: Array<{ key: ChartStatus; label: string; value: number; pct: number }>;
  selectedStatus?: "all" | ChartStatus;
  onStatusSelect?: (status: "all" | ChartStatus) => void;
}

const colors = {
  dormant: 'hsl(215, 16%, 47%)',
  allocated: 'hsl(199, 89%, 48%)',
  printed: 'hsl(38, 92%, 50%)',
  scanned: 'hsl(160, 84%, 39%)',
  blocked: 'hsl(0, 72%, 51%)',
};
type ChartStatus = keyof typeof colors;

export function QRStatusChart({ data, selectedStatus = "all", onStatusSelect }: QRStatusChartProps) {
  const chartData = data.map(row => ({ ...row, name: row.label, color: colors[row.key] }));
  const total = chartData.reduce((acc, row) => acc + row.value, 0);

  return (
    <div className="animate-fade-in">
        <div className="h-[300px]">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={chartData}
                cx="50%"
                cy="50%"
                innerRadius={60}
                outerRadius={100}
                paddingAngle={2}
                dataKey="value"
                onClick={(entry) => {
                  const key = entry?.key as ChartStatus | undefined;
                  if (!key || !onStatusSelect) return;
                  onStatusSelect(selectedStatus === key ? "all" : key);
                }}
              >
                {chartData.map((entry, index) => (
                  <Cell
                    key={`cell-${index}`}
                    fill={entry.color}
                    opacity={selectedStatus === "all" || selectedStatus === entry.key ? 1 : 0.25}
                  />
                ))}
              </Pie>
              <Tooltip
                contentStyle={{
                  backgroundColor: 'hsl(var(--card))',
                  border: '1px solid hsl(var(--border))',
                  borderRadius: '8px',
                }}
              />
              <Legend />
            </PieChart>
          </ResponsiveContainer>
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => onStatusSelect?.("all")}
            className={cn(
              "rounded-md border px-2 py-1 text-xs transition-colors",
              selectedStatus === "all"
                ? "bg-primary/10 border-primary/40 text-primary"
                : "text-muted-foreground hover:text-foreground"
            )}
          >
            All ({total.toLocaleString()})
          </button>
          {chartData.map((item) => {
            const active = selectedStatus === item.key;
            return (
              <button
                key={item.key}
                type="button"
                onClick={() => onStatusSelect?.(active ? "all" : item.key)}
                className={cn(
                  "rounded-md border px-2 py-1 text-xs transition-colors",
                  active
                    ? "bg-primary/10 border-primary/40 text-primary"
                    : "text-muted-foreground hover:text-foreground"
                )}
              >
                {item.name} {item.value.toLocaleString()} ({item.pct}%)
              </button>
            );
          })}
        </div>
    </div>
  );
}
