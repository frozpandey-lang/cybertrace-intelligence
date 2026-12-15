import React, { useEffect, useRef } from 'react';
import * as echarts from 'echarts';

interface EChartBoxProps {
  option: echarts.EChartsCoreOption;
  height?: number | string;
  onChartClick?: (params: Record<string, unknown>) => void;
}

export const EChartBox: React.FC<EChartBoxProps> = ({
  option,
  height = 300,
  onChartClick,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const instanceRef = useRef<echarts.ECharts | null>(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const chart = echarts.init(el, undefined, { renderer: 'canvas' });
    instanceRef.current = chart;

    const ro = new ResizeObserver(() => {
      chart.resize();
    });
    ro.observe(el);

    return () => {
      ro.disconnect();
      chart.dispose();
      instanceRef.current = null;
    };
  }, []);

  useEffect(() => {
    const chart = instanceRef.current;
    if (!chart) return;
    // Keep the user's map zoom/pan across data refreshes.
    let next = option;
    const prevGeo = (chart.getOption() as { geo?: Array<{ zoom?: number; center?: unknown }> } | undefined)?.geo?.[0];
    const nextGeo = (option as { geo?: Record<string, unknown> }).geo;
    if (prevGeo && nextGeo && !Array.isArray(nextGeo)) {
      next = { ...option, geo: { ...nextGeo, zoom: prevGeo.zoom ?? nextGeo.zoom, center: prevGeo.center ?? nextGeo.center } };
    }
    chart.setOption(next, { notMerge: true, lazyUpdate: true });
  }, [option]);

  useEffect(() => {
    const chart = instanceRef.current;
    if (!chart || !onChartClick) return;
    const handler = (params: unknown) => {
      onChartClick(params as Record<string, unknown>);
    };
    chart.on('click', handler);
    return () => {
      chart.off('click', handler);
    };
  }, [onChartClick]);

  return (
    <div
      ref={containerRef}
      style={{ width: '100%', height: typeof height === 'number' ? `${height}px` : height }}
    />
  );
};
