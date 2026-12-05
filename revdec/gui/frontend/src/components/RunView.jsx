import React, { useEffect, useRef } from 'react';
import { BarTrack, BarFill, StageLine, LogPanel, GhostButton, ButtonRow } from '../styles';
import { BoltIcon } from './icons';
import { prettyTime } from '../api';

const STAGE_LABEL = {
  queued: '排队中', starting: '启动中', format: '解析格式', analysis: '分析中',
  decompile: '反编译', unpack: '脱壳', container: '拆解容器', report: '生成报告', done: '完成',
};

export default function RunView({ job, onCancel }) {
  const logRef = useRef(null);
  const logs = (job && job.logs) || [];
  const progress = (job && job.progress) || 0;
  const stage = (job && job.stage) || 'starting';

  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [logs.length]);

  return (
    <div style={{ maxWidth: 720, margin: '0 auto' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 4 }}>
        <BoltIcon size={20} style={{ color: '#00aeef' }} />
        <div style={{ fontSize: 18, fontWeight: 650 }}>正在强制解码…</div>
      </div>
      <div style={{ fontSize: 13, color: '#a7acb3', marginBottom: 6 }}>
        {STAGE_LABEL[stage] || stage} · 已用 {prettyTime(job && job.elapsed)}
      </div>
      <BarTrack><BarFill $pct={progress} /></BarTrack>
      <StageLine>
        <span>{progress}%</span>
        <span style={{ maxWidth: '70%', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
          {(logs[logs.length - 1]) || '等待分析引擎输出…'}
        </span>
      </StageLine>
      <LogPanel ref={logRef}>{logs.join('\n') || '（暂无日志）'}</LogPanel>
      <ButtonRow style={{ marginTop: 16 }}><GhostButton onClick={onCancel}>取消</GhostButton></ButtonRow>
    </div>
  );
}
