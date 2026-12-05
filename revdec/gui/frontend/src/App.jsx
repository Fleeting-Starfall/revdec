import React, { useCallback, useEffect, useRef, useState } from 'react';
import { GlobalStyle, Shell, Card, Footer, Toast } from './styles';
import BrandHeader from './components/BrandHeader';
import Stepper from './components/Stepper';
import SelectStep from './components/SelectStep';
import ConfigStep from './components/ConfigStep';
import RunView from './components/RunView';
import ResultView from './components/ResultView';
import { health, createJob, getJob, cancelJob } from './api';

export default function App() {
  const [connected, setConnected] = useState(false);
  const [version, setVersion] = useState('1.5');
  const [phase, setPhase] = useState('wizard');
  const [step, setStep] = useState(1);
  const [target, setTarget] = useState(null);
  const [profile, setProfile] = useState('balanced');
  const [force, setForce] = useState(true);
  const [vmTrace, setVmTrace] = useState(false);
  const [outputDir, setOutputDir] = useState('');
  const [busy, setBusy] = useState(false);
  const [jobId, setJobId] = useState('');
  const [job, setJob] = useState(null);
  const [error, setError] = useState('');
  const [toastMsg, setToastMsg] = useState('');
  const toastTimer = useRef(null);

  const toast = useCallback((msg, level = 'info') => {
    setToastMsg({ text: msg, level });
    if (toastTimer.current) clearTimeout(toastTimer.current);
    toastTimer.current = setTimeout(() => setToastMsg(''), 4200);
  }, []);

  // 预览模式：?demo=config|running|result|fail 直接展示对应界面
  useEffect(() => {
    const demo = new URLSearchParams(window.location.search).get('demo');
    if (!demo) return;
    setTarget({ path: '/tmp/demo/sample.exe', name: 'sample.exe', size: 1258291, isDir: false });
    if (demo === 'config') setStep(2);
    if (demo === 'running') {
      setPhase('running');
      setJob({ status: 'running', stage: 'analysis', progress: 62, elapsed: 24,
        logs: ['[revdec] triage: format=pe subformat=dotnet', '[revdec] backend lief (format)', '[revdec] backend pefile (format)', '[revdec] backend radare2 (analysis)', '[revdec] radare2: 312 functions recovered, 25 decompiled'] });
    }
    if (demo === 'result') {
      setPhase('done');
      setJob({ status: 'done', elapsed: 42, result: { summary: {
        path: '/tmp/demo/sample.exe', format: 'pe', subformat: 'dotnet', arch: 'x86_64', bits: 64,
        size: 1258291, functions: 312, imports: 96, strings: 640, children: 0,
        risk: { score: 56, band: 'high' }, loadfix: { load_score: 96, partial: false },
        unpack: { packed: true, oep: '0x401000', stop_reason: 'oep' },
        vm_shell: { protections: [] }, elapsed: 42, errors_count: 0 } } });
    }
    if (demo === 'fail') {
      setPhase('error');
      setError('未能恢复真实入口点：壳使用虚拟机保护，已保留内存快照供进一步分析');
    }
  }, []);

  useEffect(() => {
    let alive = true;
    const tick = async () => {
      const h = await health();
      if (!alive) return;
      setConnected(!!(h && h.ok));
      if (h && h.version) setVersion(h.version);
    };
    tick();
    const t = setInterval(tick, 10000);
    return () => { alive = false; clearInterval(t); };
  }, []);

  useEffect(() => {
    if (phase !== 'running' || !jobId) return;
    let alive = true;
    const poll = async () => {
      const j = await getJob(jobId);
      if (!alive) return;
      if (j && !j.error) setJob(j);
      if (j.status === 'done') setPhase('done');
      else if (j.status === 'failed') { setError(j.error || '分析失败'); setPhase('error'); }
      else if (j.status === 'cancelled') { setError('已取消'); setPhase('error'); }
    };
    const t = setInterval(poll, 700);
    poll();
    return () => { alive = false; clearInterval(t); };
  }, [phase, jobId]);

  const start = async () => {
    if (!target) return toast('请先选择目标文件', 'error');
    setBusy(true);
    setError('');
    setJob(null);
    const res = await createJob(target.path, profile, force, vmTrace, outputDir);
    setBusy(false);
    if (!res || !res.id) return toast('创建任务失败：' + ((res && res.error) || '未知错误'), 'error');
    setJobId(res.id);
    setPhase('running');
  };

  const cancel = async () => {
    if (jobId) await cancelJob(jobId);
    setPhase('error');
    setError('已取消');
  };

  const reset = () => {
    setPhase('wizard'); setStep(1); setTarget(null); setJobId(''); setJob(null); setError('');
  };

  return (
    <GlobalStyle>
      <Shell>
        <BrandHeader connected={connected} version={version} />
        <Card>
          {phase === 'wizard' && (
            <>
              <Stepper step={step} />
              <div style={{ marginTop: 26 }}>
                {step === 1 ? (
                  <SelectStep target={target} setTarget={setTarget} onNext={() => setStep(2)} toast={toast} />
                ) : (
                  <ConfigStep target={target} profile={profile} setProfile={setProfile}
                    force={force} setForce={setForce} vmTrace={vmTrace} setVmTrace={setVmTrace}
                    onBack={() => setStep(1)} onStart={start} busy={busy}
                    outputDir={outputDir} setOutputDir={setOutputDir} toast={toast} />
                )}
              </div>
            </>
          )}
          {phase === 'running' && <RunView job={job} onCancel={cancel} />}
          {(phase === 'done' || phase === 'error') && (
            <ResultView ok={phase === 'done'} job={job} jobId={jobId} error={error}
              onRetry={start} onReset={reset} />
          )}
        </Card>
        <Footer>revdec · 强制解码器 · 本地运行，样本不离开本机 · 仅用于合法的安全分析与互操作研究</Footer>
      </Shell>
      {toastMsg && toastMsg.text && <Toast $level={toastMsg.level}>{toastMsg.text}</Toast>}
    </GlobalStyle>
  );
}
