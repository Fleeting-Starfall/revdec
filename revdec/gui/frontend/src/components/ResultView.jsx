import React from 'react';
import { BigMark, ResultTitle, ResultSub, StatGrid, Stat, StatLabel, StatValue, ButtonRow, PrimaryButton, GhostButton, LinkButton } from '../styles';
import { CheckIcon, CrossIcon } from './icons';
import { prettySize, prettyTime, openPath } from '../api';

function dirname(p) {
  if (!p) return '';
  const i = p.lastIndexOf('/');
  return i > 0 ? p.slice(0, i) : p;
}

export default function ResultView({ ok, job, jobId, error, onRetry, onReset }) {
  const result = (job && job.result) || {};
  const summary = result.summary || {};
  const risk = summary.risk || {};
  const loadfix = summary.loadfix || {};
  const unpack = summary.unpack || {};
  const elapsed = (job && job.elapsed) || summary.elapsed || 0;

  const downloadHtml = () => window.open(`/api/jobs/${jobId}/report.html`, '_blank');
  const downloadJson = () => window.open(`/api/jobs/${jobId}/report.json`, '_blank');
  const openFolder = async () => {
    const target = dirname(result.report_html || result.report_json) || dirname((result.artifacts || [])[0]);
    if (target) await openPath(target);
  };

  const stats = [
    { label: '格式', value: summary.format ? `${summary.format}${summary.subformat ? '/' + summary.subformat : ''}` : '—' },
    { label: '架构', value: summary.arch ? `${summary.arch} ${summary.bits || ''}位` : '—' },
    { label: '文件大小', value: prettySize(summary.size) },
    { label: '函数数', value: summary.functions != null ? summary.functions : '—' },
    { label: '导入', value: summary.imports != null ? summary.imports : '—' },
    { label: '字符串', value: summary.strings != null ? summary.strings : '—' },
    { label: '风险分', value: risk.score != null ? `${risk.score} / ${risk.band || ''}` : '—' },
    { label: '耗时', value: prettyTime(elapsed) },
  ];
  const vm = summary.vm_shell || {};

  return (
    <div style={{ maxWidth: 860, margin: '0 auto' }}>
      <BigMark $ok={ok}>{ok ? <CheckIcon size={42} /> : <CrossIcon size={38} />}</BigMark>
      <ResultTitle>{ok ? '解码完成' : '分析未完成'}</ResultTitle>
      <ResultSub>
        {ok ? `${(summary.path || '').split('/').pop() || '目标'} 已分析完成`
            : (error || (job && job.error) || '请查看日志与报告，或调整配置后重试')}
      </ResultSub>
      {ok && (
        <>
          <StatGrid>
            {stats.map((s) => (
              <Stat key={s.label}><StatLabel>{s.label}</StatLabel><StatValue>{s.value}</StatValue></Stat>
            ))}
          </StatGrid>
          {(unpack.packed || unpack.oep || loadfix.load_score != null || (vm.protections && vm.protections.length)) && (
            <div style={{ background: 'rgba(0,0,0,.16)', border: '1px solid rgba(255,255,255,.08)', borderRadius: 8, padding: '12px 16px', marginBottom: 18, fontSize: 13, color: '#d6d9dd' }}>
              {unpack.packed && <div>加壳：{Array.isArray(unpack.packed) ? unpack.packed.join(', ') : '是'}{unpack.oep ? `，入口 ${unpack.oep}` : ''}{unpack.stop_reason ? `，停止原因 ${unpack.stop_reason}` : ''}</div>}
              {loadfix.load_score != null && loadfix.load_score > 0 && <div>重建镜像可加载性：{loadfix.load_score} / 100{loadfix.partial ? '（部分）' : ''}</div>}
              {vm.protections && vm.protections.length > 0 && (
                <div>虚拟机壳：{vm.protections.map((p) => `${p.product || p.name || '未知'} ${p.confidence || ''}`).join('，')}</div>
              )}
              {summary.children > 0 && <div>嵌套子对象：{summary.children} 个</div>}
            </div>
          )}
          <ButtonRow>
            <PrimaryButton onClick={downloadHtml}>下载网页报告</PrimaryButton>
            <GhostButton onClick={downloadJson}>下载 JSON</GhostButton>
            <GhostButton onClick={openFolder}>打开输出目录</GhostButton>
            <LinkButton onClick={onReset}>再解一个</LinkButton>
          </ButtonRow>
        </>
      )}
      {!ok && (
        <ButtonRow>
          <PrimaryButton onClick={onRetry}>重试</PrimaryButton>
          <GhostButton onClick={onReset}>重新开始</GhostButton>
        </ButtonRow>
      )}
    </div>
  );
}
