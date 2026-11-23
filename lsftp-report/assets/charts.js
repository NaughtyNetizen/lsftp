(function () {
  var style = getComputedStyle(document.documentElement);
  var accent = style.getPropertyValue('--accent').trim();
  var accent2 = style.getPropertyValue('--accent2').trim();
  var ink = style.getPropertyValue('--ink').trim();
  var muted = style.getPropertyValue('--muted').trim();
  var rule = style.getPropertyValue('--rule').trim();
  var bg2 = style.getPropertyValue('--bg2').trim();

  // --- Mermaid 初始化 ---
  if (window.mermaid) {
    mermaid.initialize({ startOnLoad: true, theme: 'neutral', securityLevel: 'loose' });
  }

  // --- Chart: 模块测试分布 ---
  var el = document.getElementById('chart-tests');
  if (el && window.echarts) {
    var chart = echarts.init(el, null, { renderer: 'svg' });
    chart.setOption({
      animation: false,
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' }, appendToBody: true },
      grid: { left: 48, right: 24, top: 40, bottom: 40 },
      xAxis: {
        type: 'category',
        data: ['lsftp-common\n（协议层）', 'lsftp-server\n（服务端）', 'lsftp-client\n（客户端）'],
        axisLine: { lineStyle: { color: rule } },
        axisTick: { show: false },
        axisLabel: { color: muted, fontSize: 12, lineHeight: 16 }
      },
      yAxis: {
        type: 'value',
        name: '测试数',
        nameTextStyle: { color: muted },
        axisLine: { show: false },
        splitLine: { lineStyle: { color: rule } },
        axisLabel: { color: muted }
      },
      series: [{
        type: 'bar',
        data: [24, 151, 82],
        barWidth: '42%',
        itemStyle: { color: accent, borderRadius: [4, 4, 0, 0] },
        label: { show: true, position: 'top', color: ink, fontWeight: 700, fontFamily: 'JetBrainsMono, monospace' }
      }]
    });
    window.addEventListener('resize', function () { chart.resize(); });
  }
})();
