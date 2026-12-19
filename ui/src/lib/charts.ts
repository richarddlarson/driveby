// Apache ECharts, only the parts the report uses (D-022), and the report's chart theme. Charts
// draw on a canvas; tooltips are canvas text too (`renderMode: 'richText'`), never HTML, and every
// label from data passes through `chartText` (spec 12 §6).

import {
  BarChart,
  HeatmapChart,
  LineChart,
  MapChart,
  SankeyChart,
  ScatterChart,
} from 'echarts/charts';
import {
  AriaComponent,
  CalendarComponent,
  DataZoomComponent,
  GeoComponent,
  GridComponent,
  LegendComponent,
  MarkAreaComponent,
  TooltipComponent,
  VisualMapComponent,
} from 'echarts/components';
import * as echarts from 'echarts/core';
import { CanvasRenderer } from 'echarts/renderers';
import world from './world.json';

echarts.use([
  BarChart,
  HeatmapChart,
  LineChart,
  MapChart,
  SankeyChart,
  ScatterChart,
  AriaComponent,
  CalendarComponent,
  DataZoomComponent,
  GeoComponent,
  GridComponent,
  LegendComponent,
  MarkAreaComponent,
  TooltipComponent,
  VisualMapComponent,
  CanvasRenderer,
]);

// The shapes' names are ISO country codes; `countryName` gives the names people read.
echarts.registerMap('world', world.shapes as unknown as Parameters<typeof echarts.registerMap>[1]);

const NAMES = world.names as Record<string, string>;

/** A country's name from its ISO code, or the code itself. */
export function countryName(code: string): string {
  if (code === '') return 'Unknown';
  return Object.hasOwn(NAMES, code) ? (NAMES[code] ?? code) : code;
}

export { echarts };
export type Option = echarts.EChartsCoreOption;

/** The colors and type charts take from the page's style and mode. */
export interface ChartTheme {
  dark: boolean;
  surface: string;
  ink: string;
  ink2: string;
  grid: string;
  axis: string;
  accent: string;
  font: string;
  ramp: string[];
}

export function readTheme(): ChartTheme {
  const css = getComputedStyle(document.documentElement);
  const v = (name: string) => css.getPropertyValue(name).trim();
  return {
    dark: document.documentElement.dataset.mode !== 'light',
    surface: v('--surface'),
    ink: v('--ink'),
    ink2: v('--ink-2'),
    grid: v('--grid'),
    axis: v('--axis'),
    accent: v('--accent'),
    font: v('--font-chart') || 'system-ui, sans-serif',
    ramp: [v('--ramp-0'), v('--ramp-1'), v('--ramp-2'), v('--ramp-3'), v('--ramp-4')],
  };
}

/** What every chart shares: text in the page's ink, canvas tooltips, and ARIA descriptions. */
export function base(theme: ChartTheme, label: string): Option {
  return {
    backgroundColor: 'transparent',
    textStyle: { color: theme.ink2, fontFamily: theme.font, fontSize: 12 },
    animationDuration: 300,
    aria: { enabled: true, label: { description: label } },
    tooltip: {
      renderMode: 'richText',
      backgroundColor: theme.surface,
      borderColor: theme.axis,
      borderWidth: 1,
      textStyle: { color: theme.ink, fontFamily: theme.font, fontSize: 12 },
      confine: true,
    },
  };
}

export function axisStyle(theme: ChartTheme): Record<string, unknown> {
  return {
    axisLine: { lineStyle: { color: theme.axis } },
    axisTick: { lineStyle: { color: theme.axis } },
    axisLabel: { color: theme.ink2, fontFamily: theme.font },
    splitLine: { lineStyle: { color: theme.grid } },
  };
}
