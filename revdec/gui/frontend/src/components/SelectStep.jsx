import React, { useRef, useState } from 'react';
import { DropZone, DropName, DropMeta, PrimaryButton, GhostButton, ButtonRow, LinkButton } from '../styles';
import { FileIcon } from './icons';
import { chooseFile, chooseDir, upload, prettySize } from '../api';

export default function SelectStep({ target, setTarget, onNext, toast }) {
  const [hot, setHot] = useState(false);
  const [uploadPct, setUploadPct] = useState(null);
  const fileInput = useRef(null);

  const pickFile = async () => {
    const res = await chooseFile();
    if (res.cancelled) return;
    if (res.error) return toast('打开文件选择框失败：' + res.error, 'error');
    if (res.path) setTarget({ path: res.path, name: res.path.split('/').pop(), size: res.size || 0, isDir: false });
  };

  const pickDir = async () => {
    const res = await chooseDir();
    if (res.cancelled) return;
    if (res.error) return toast('打开目录选择框失败：' + res.error, 'error');
    if (res.path) setTarget({ path: res.path, name: res.path.split('/').pop(), size: 0, isDir: true });
  };

  const doUpload = async (file) => {
    if (!file) return;
    if (file.size > 512 * 1024 * 1024) return toast('文件超过 512MB 上传限制，请使用"浏览文件"直接选择本地路径', 'error');
    setUploadPct(0);
    const res = await upload(file, setUploadPct);
    setUploadPct(null);
    if (res.error) return toast('上传失败：' + res.error, 'error');
    setTarget({ path: res.path, name: res.name || file.name, size: res.size || file.size, isDir: false });
  };

  return (
    <div style={{ maxWidth: 640, margin: '0 auto' }}>
      <DropZone
        $hot={hot}
        onClick={() => fileInput.current && fileInput.current.click()}
        onDragOver={(e) => { e.preventDefault(); setHot(true); }}
        onDragLeave={() => setHot(false)}
        onDrop={(e) => {
          e.preventDefault();
          setHot(false);
          doUpload(e.dataTransfer.files && e.dataTransfer.files[0]);
        }}
      >
        <FileIcon size={40} />
        {target ? (
          <>
            <DropName>{target.name}</DropName>
            <DropMeta>{target.path}{target.size ? ' · ' + prettySize(target.size) : ''}</DropMeta>
          </>
        ) : (
          <>
            <DropName>拖入可执行文件</DropName>
            <DropMeta>支持 EXE / DLL / APK / 应用包 / 安装包 / 任意二进制</DropMeta>
          </>
        )}
        {uploadPct !== null && <DropMeta>正在上传… {uploadPct}%</DropMeta>}
        <input
          type="file"
          ref={fileInput}
          style={{ display: 'none' }}
          onChange={(e) => {
            const f = e.target.files && e.target.files[0];
            if (f) doUpload(f);
            e.target.value = '';
          }}
        />
      </DropZone>
      <ButtonRow style={{ marginTop: 18 }}>
        <PrimaryButton onClick={pickFile}>浏览文件</PrimaryButton>
        <GhostButton onClick={pickDir}>选择目录</GhostButton>
      </ButtonRow>
      <div style={{ textAlign: 'center', marginTop: 12 }}>
        <LinkButton onClick={() => setTarget(null)} style={{ visibility: target ? 'visible' : 'hidden' }}>重新选择</LinkButton>
      </div>
      <ButtonRow style={{ marginTop: 8 }}>
        <PrimaryButton disabled={!target} onClick={onNext}>下一步：配置</PrimaryButton>
      </ButtonRow>
    </div>
  );
}
