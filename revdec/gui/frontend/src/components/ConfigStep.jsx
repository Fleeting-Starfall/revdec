import React from 'react';
import { Preset, PresetName, PresetHint, SwitchRow, Switch, PrimaryButton, GhostButton, ButtonRow, LinkButton } from '../styles';
import { chooseDir } from '../api';
import { ShieldIcon, BoltIcon } from './icons';

const PRESETS = [
  { id: 'fast', name: '快速', hint: '符号级/轻量分析，适合批量摸底与快速查看结构' },
  { id: 'balanced', name: '均衡（推荐）', hint: '自动选择反编译深度，日常分析首选' },
  { id: 'deep', name: '深度', hint: '更长预算、更多反编译，单目标深挖' },
];

export default function ConfigStep({ target, profile, setProfile, force, setForce, vmTrace, setVmTrace, onBack, onStart, busy, outputDir, setOutputDir, toast }) {
  const pickOut = async () => {
    const res = await chooseDir();
    if (res.cancelled) return;
    if (res.error) return toast && toast('选择输出目录失败：' + res.error, 'error');
    if (res.path) setOutputDir(res.path);
  };

  return (
    <div style={{ maxWidth: 560, margin: '0 auto' }}>
      <div style={{ fontSize: 13, color: '#a7acb3', marginBottom: 8, wordBreak: 'break-all' }}>
        目标：<span style={{ color: '#fff' }}>{target ? target.name : '未选择'}</span>
      </div>
      {PRESETS.map((p) => (
        <Preset key={p.id} $on={profile === p.id} onClick={() => setProfile(p.id)}>
          <div>
            <PresetName $on={profile === p.id}>{p.name}</PresetName>
            <PresetHint>{p.hint}</PresetHint>
          </div>
          {profile === p.id && <span style={{ color: '#00aeef', fontWeight: 700 }}>✓</span>}
        </Preset>
      ))}
      <div style={{ margin: '14px 0 6px', borderTop: '1px solid rgba(255,255,255,.08)', paddingTop: 10 }}>
        <SwitchRow onClick={() => setForce(!force)}>
          <span><ShieldIcon size={16} style={{ verticalAlign: '-3px', marginRight: 6 }} />强制脱壳（模拟执行寻找入口点）</span>
          <Switch $on={force} />
        </SwitchRow>
        <SwitchRow onClick={() => setVmTrace(!vmTrace)}>
          <span><BoltIcon size={15} style={{ verticalAlign: '-2px', marginRight: 6 }} />追踪商业虚拟机壳（更慢，产出更多取证信息）</span>
          <Switch $on={vmTrace} />
        </SwitchRow>
      </div>
      <div style={{ marginTop: 10, borderTop: '1px solid rgba(255,255,255,.08)', paddingTop: 10, fontSize: 13 }}>
        <div style={{ color: '#a7acb3', marginBottom: 6 }}>输出目录</div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
          <code style={{ fontSize: 12, color: '#d6d9dd', background: 'rgba(0,0,0,.18)', padding: '6px 10px', borderRadius: 6, flex: 1, minWidth: 220, wordBreak: 'break-all' }}>
            {outputDir || '默认：应用数据目录/out/gui-jobs/任务ID/'}
          </code>
          <GhostButton style={{ width: 132, height: 38, fontSize: 13 }} onClick={pickOut}>选择目录</GhostButton>
          {outputDir && <LinkButton onClick={() => setOutputDir('')}>恢复默认</LinkButton>}
        </div>
      </div>

      <ButtonRow style={{ marginTop: 18 }}>
        <GhostButton onClick={onBack}>返回</GhostButton>
        <PrimaryButton disabled={busy} onClick={onStart}>{busy ? '正在提交…' : '开始强制解码'}</PrimaryButton>
      </ButtonRow>
    </div>
  );
}
