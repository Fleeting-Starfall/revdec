import React from 'react';
import { StepGrid, StepCol, StepIcon, StepTitle, StepHint, DashLine } from '../styles';
import { FileIcon, ChipIcon, BoltIcon } from './icons';

export default function Stepper({ step }) {
  const cols = [
    { icon: <FileIcon />, title: '选择目标', hint: '拖入或选择一个可执行文件 / 应用包 / 安装包' },
    { icon: <ChipIcon />, title: '分析配置', hint: '选择分析预算与是否强制脱壳、追踪虚拟机壳' },
    { icon: <BoltIcon />, title: '强制解码', hint: '开始分析并实时查看进度与日志' },
  ];
  return (
    <StepGrid>
      {cols.map((c, i) => {
        const n = i + 1;
        const active = step === n;
        const done = step > n;
        return (
          <StepCol key={c.title} $dim={!active && !done}>
            <StepIcon $active={active} $done={done}>{done ? '✓' : c.icon}</StepIcon>
            {i < 2 && <DashLine />}
            <StepTitle>{c.title}</StepTitle>
            <StepHint>{c.hint}</StepHint>
          </StepCol>
        );
      })}
    </StepGrid>
  );
}
