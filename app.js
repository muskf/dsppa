import {
  candidateCodesFromOcr,
  formatRegcode,
  normalizeMachineCode,
} from './algorithm.js';

const TESSERACT_URL = 'https://cdn.jsdelivr.net/npm/tesseract.js@7.0.0/dist/tesseract.min.js';
const OCR_WHITELIST = '0123456789ABCDEFabcdefOoQqIiLlJjSsZzGgTtUu-–— ';

const SAMPLES = {
  main: 'DA4D-2B5A-AA6C-DB7A',
  sub: '8122-7567-1043-4063',
};

const KIND_LABELS = {
  main: '主控 · V12.1',
  sub: '分控 · 寻呼',
};

const OCR_PHASES = {
  'loading tesseract core': [4, 28, '正在加载识别引擎'],
  'initializing tesseract': [28, 42, '正在初始化识别引擎'],
  'initializing api': [42, 55, '正在初始化识别接口'],
  'loading language traineddata': [55, 75, '正在加载数字字库'],
  'recognizing text': [75, 100, '正在识别图片中的机器码'],
};

const el = {
  input: document.querySelector('#machineCode'),
  codeField: document.querySelector('#codeField'),
  clearInput: document.querySelector('#clearInput'),
  charCount: document.querySelector('#charCount'),
  inputHint: document.querySelector('#inputHint'),
  useExample: document.querySelector('#useExample'),
  kindRadios: [...document.querySelectorAll('input[name="kind"]')],
  outputPanel: document.querySelector('.output-panel'),
  outputKind: document.querySelector('#outputKind'),
  outputCode: document.querySelector('#outputCode'),
  outputStatus: document.querySelector('#outputStatus'),
  copyButton: document.querySelector('#copyButton'),
  copyButtonLabel: document.querySelector('#copyButtonLabel'),
  ocrZone: document.querySelector('#ocrZone'),
  ocrFile: document.querySelector('#ocrFile'),
  ocrTrigger: document.querySelector('#ocrTrigger'),
  ocrProgress: document.querySelector('#ocrProgress'),
  ocrPreview: document.querySelector('#ocrPreview'),
  ocrStatus: document.querySelector('#ocrStatus'),
  ocrPercent: document.querySelector('#ocrPercent'),
  ocrProgressBar: document.querySelector('#ocrProgressBar'),
  progressTrack: document.querySelector('.progress-track'),
  ocrResult: document.querySelector('#ocrResult'),
  ocrResultPreview: document.querySelector('#ocrResultPreview'),
  ocrResultText: document.querySelector('#ocrResultText'),
  ocrRawDetails: document.querySelector('#ocrRawDetails'),
  ocrRawText: document.querySelector('#ocrRawText'),
  ocrRetry: document.querySelector('#ocrRetry'),
  toast: document.querySelector('#toast'),
};

const state = {
  kind: 'main',
  regcode: '',
  lastRenderedKey: '',
  ocrBusy: false,
  previewUrl: '',
};

let tesseractLoader = null;
let ocrWorker = null;
let progressSink = null;
let visibleProgress = 0;
let toastTimer = 0;
let copyLabelTimer = 0;

function digitsOnly(value) {
  return String(value ?? '').toUpperCase().replace(/[^0-9A-F]/g, '').slice(0, 16);
}

function setInputHint(message, isError = false) {
  el.inputHint.textContent = message;
  el.inputHint.classList.toggle('is-error', isError);
}

function renderEmptyOutput(statusText, hasError = false) {
  state.regcode = '';
  state.lastRenderedKey = '';
  el.outputPanel.classList.remove('is-ready');
  el.outputPanel.classList.toggle('has-error', hasError);
  el.outputCode.classList.remove('is-entering');
  el.outputCode.innerHTML = '<span class="output-placeholder">等待输入<span class="placeholder-dots" aria-hidden="true"><i></i><i></i><i></i><i></i></span></span>';
  el.outputStatus.textContent = statusText;
  el.copyButton.disabled = true;
  resetCopyLabel();
}

function formatForDisplay(kind, raw) {
  return kind === 'sub' ? raw.replace(/(.{4})(?=.)/g, '$1 ') : raw;
}

function updateOutput() {
  const hex = digitsOnly(el.input.value);
  el.charCount.textContent = `${hex.length} / 16`;
  el.clearInput.hidden = el.input.value.length === 0;
  el.codeField.classList.toggle('is-complete', hex.length === 16);

  if (hex.length < 16) {
    const remaining = 16 - hex.length;
    renderEmptyOutput(`还需输入 ${remaining} 位 · 满 16 位立即出码`);
    setInputHint('输入时自动补充分隔符');
    return;
  }

  try {
    const raw = formatRegcode(state.kind, normalizeMachineCode(hex));
    const display = formatForDisplay(state.kind, raw);
    const renderKey = `${state.kind}:${raw}`;
    state.regcode = raw;
    el.outputPanel.classList.remove('has-error');
    el.outputPanel.classList.add('is-ready');
    el.outputStatus.textContent = state.kind === 'main'
      ? '已按主控 V12.1 算法生成 · 核对后复制'
      : '已按分控算法生成 · 核对后复制';
    el.copyButton.disabled = false;
    resetCopyLabel();

    if (renderKey !== state.lastRenderedKey) {
      el.outputCode.textContent = display;
      el.outputCode.setAttribute('aria-label', `注册码 ${display}`);
      state.lastRenderedKey = renderKey;
      el.outputCode.classList.remove('is-entering');
      void el.outputCode.offsetWidth;
      el.outputCode.classList.add('is-entering');
    }
    setInputHint(hex.length === 16 ? '机器码已填满，注册码已更新' : '输入时自动补充分隔符');
  } catch (error) {
    renderEmptyOutput(error instanceof Error ? error.message : '当前机器码无法生成注册码', true);
    setInputHint(error instanceof Error ? error.message : '当前机器码无法生成注册码', true);
  }
}

function setKind(kind) {
  state.kind = kind === 'sub' ? 'sub' : 'main';
  el.outputKind.textContent = KIND_LABELS[state.kind];
  el.useExample.textContent = state.kind === 'main' ? '填入主控示例' : '填入分控示例';
  el.input.setAttribute(
    'aria-label',
    state.kind === 'main' ? '输入主控 16 位机器码' : '输入分控 16 位机器码',
  );
  updateOutput();
}

function handleCodeInput() {
  const formatted = normalizeMachineCode(el.input.value);
  if (el.input.value !== formatted) el.input.value = formatted;
  updateOutput();
}

function resetCopyLabel() {
  window.clearTimeout(copyLabelTimer);
  el.copyButtonLabel.textContent = '复制注册码';
}

function showToast(message) {
  window.clearTimeout(toastTimer);
  el.toast.textContent = message;
  el.toast.classList.add('is-visible');
  toastTimer = window.setTimeout(() => el.toast.classList.remove('is-visible'), 2200);
}

async function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const helper = document.createElement('textarea');
  helper.value = text;
  helper.setAttribute('readonly', '');
  helper.style.position = 'fixed';
  helper.style.opacity = '0';
  document.body.appendChild(helper);
  helper.select();
  const copied = document.execCommand('copy');
  helper.remove();
  if (!copied) throw new Error('copy failed');
}

async function handleCopy() {
  if (!state.regcode) return;
  try {
    await copyText(state.regcode);
    el.copyButtonLabel.textContent = '已复制';
    showToast('注册码已复制');
    window.clearTimeout(copyLabelTimer);
    copyLabelTimer = window.setTimeout(resetCopyLabel, 1800);
  } catch {
    showToast('复制失败，请长按注册码手动复制');
  }
}

function handleExample() {
  el.input.value = SAMPLES[state.kind];
  resetOcrView();
  updateOutput();
  el.input.focus();
  el.input.setSelectionRange(el.input.value.length, el.input.value.length);
}

// ------------------------------------------------------------------ OCR
function loadTesseract() {
  if (window.Tesseract) return Promise.resolve(window.Tesseract);
  if (tesseractLoader) return tesseractLoader;

  tesseractLoader = new Promise((resolve, reject) => {
    const script = document.createElement('script');
    script.src = TESSERACT_URL;
    script.async = true;
    script.crossOrigin = 'anonymous';
    script.onload = () => {
      if (window.Tesseract) resolve(window.Tesseract);
      else reject(new Error('OCR 组件没有正确载入'));
    };
    script.onerror = () => reject(new Error('OCR 组件下载失败，请检查网络后重试'));
    document.head.appendChild(script);
  }).catch((error) => {
    tesseractLoader = null;
    throw error;
  });
  return tesseractLoader;
}

function reportProgress(message, progress) {
  const mapped = Math.max(visibleProgress, Math.min(100, Math.round(progress)));
  visibleProgress = mapped;
  el.ocrStatus.textContent = message;
  el.ocrPercent.textContent = `${mapped}%`;
  el.ocrProgressBar.style.width = `${mapped}%`;
  el.progressTrack.setAttribute('aria-valuenow', String(mapped));
}

function handleWorkerLog(message) {
  if (!progressSink || !message) return;
  if (message.status === 'recognizing text') {
    const [start, end, label] = OCR_PHASES[message.status];
    progressSink(label, start + (end - start) * (message.progress ?? 0));
    return;
  }
  const phase = OCR_PHASES[message.status];
  if (phase) {
    const [start, end, label] = phase;
    progressSink(label, start + (end - start) * (message.progress ?? 1));
  }
}

async function getOcrWorker() {
  if (ocrWorker) return ocrWorker;
  const Tesseract = await loadTesseract();
  ocrWorker = await Tesseract.createWorker('eng', 1, { logger: handleWorkerLog });
  return ocrWorker;
}

async function loadImageSource(file) {
  if ('createImageBitmap' in window) {
    try {
      const bitmap = await createImageBitmap(file);
      return {
        source: bitmap,
        width: bitmap.width,
        height: bitmap.height,
        close: () => bitmap.close(),
      };
    } catch {
      // 某些旧版浏览器无法直接解码，回退到 <img>。
    }
  }

  const url = URL.createObjectURL(file);
  try {
    const image = await new Promise((resolve, reject) => {
      const img = new Image();
      img.onload = () => resolve(img);
      img.onerror = () => reject(new Error('无法读取这张图片，请改用 JPG 或 PNG'));
      img.src = url;
    });
    return {
      source: image,
      width: image.naturalWidth,
      height: image.naturalHeight,
      close: () => URL.revokeObjectURL(url),
    };
  } catch (error) {
    URL.revokeObjectURL(url);
    throw error;
  }
}

async function preprocessImage(file) {
  const loaded = await loadImageSource(file);
  try {
    const longest = Math.max(loaded.width, loaded.height);
    if (!longest) throw new Error('图片尺寸为空');

    let scale = 1;
    if (longest > 2200) scale = 2200 / longest;
    else if (longest < 1200) scale = Math.min(2, 1500 / longest);

    const width = Math.max(1, Math.round(loaded.width * scale));
    const height = Math.max(1, Math.round(loaded.height * scale));
    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    if (!ctx) throw new Error('当前浏览器不支持图片处理');

    ctx.fillStyle = '#fff';
    ctx.fillRect(0, 0, width, height);
    ctx.drawImage(loaded.source, 0, 0, width, height);

    const imageData = ctx.getImageData(0, 0, width, height);
    const pixels = imageData.data;
    const histogram = new Uint32Array(256);
    let graySum = 0;
    const gray = new Uint8ClampedArray(width * height);

    for (let i = 0, p = 0; i < pixels.length; i += 4, p += 1) {
      const value = Math.round(0.299 * pixels[i] + 0.587 * pixels[i + 1] + 0.114 * pixels[i + 2]);
      gray[p] = value;
      graySum += value;
      histogram[value] += 1;
    }

    const total = gray.length;
    const percentile = (ratio) => {
      const target = Math.max(1, Math.floor(total * ratio));
      let acc = 0;
      for (let value = 0; value < 256; value += 1) {
        acc += histogram[value];
        if (acc >= target) return value;
      }
      return 255;
    };
    let minimum = 0;
    while (minimum < 255 && histogram[minimum] === 0) minimum += 1;
    let maximum = 255;
    while (maximum > 0 && histogram[maximum] === 0) maximum -= 1;

    let low = percentile(0.005);
    let high = percentile(0.995);
    // 小字大面积留白时，百分位可能同时落在背景上；此时退回到实际最小/最大值。
    if (maximum - minimum < 16) {
      low = 0;
      high = 255;
    } else if (high - low < 24) {
      low = minimum;
      high = maximum;
    }
    const span = Math.max(1, high - low);
    const invert = graySum / total < 112;

    for (let i = 0, p = 0; i < pixels.length; i += 4, p += 1) {
      const stretched = Math.max(0, Math.min(255, Math.round(((gray[p] - low) * 255) / span)));
      const value = invert ? 255 - stretched : stretched;
      pixels[i] = value;
      pixels[i + 1] = value;
      pixels[i + 2] = value;
      pixels[i + 3] = 255;
    }
    ctx.putImageData(imageData, 0, 0);
    return canvas;
  } finally {
    loaded.close();
  }
}

function releasePreview() {
  if (state.previewUrl) {
    URL.revokeObjectURL(state.previewUrl);
    state.previewUrl = '';
  }
}

function resetOcrView() {
  releasePreview();
  el.ocrProgress.hidden = true;
  el.ocrResult.hidden = true;
  el.ocrTrigger.hidden = false;
  el.ocrPreview.removeAttribute('src');
  el.ocrResultPreview.removeAttribute('src');
}

function setOcrBusy(busy, previewUrl = '') {
  state.ocrBusy = busy;
  el.ocrTrigger.disabled = busy;
  el.useExample.disabled = busy;
  el.ocrZone.setAttribute('aria-busy', String(busy));
  el.ocrTrigger.hidden = busy;
  el.ocrProgress.hidden = !busy;
  el.ocrResult.hidden = true;
  if (busy) {
    releasePreview();
    state.previewUrl = previewUrl;
    el.ocrPreview.src = previewUrl;
    el.ocrResultPreview.src = previewUrl;
    visibleProgress = 2;
    reportProgress('正在读取图片…', 2);
  }
}

function showOcrError(message, rawText = '') {
  el.ocrProgress.hidden = true;
  el.ocrResult.hidden = false;
  el.ocrTrigger.hidden = false;
  el.ocrResultText.textContent = message;
  el.ocrResultText.classList.add('is-error');
  el.ocrRawText.textContent = rawText || '（没有识别到文字）';
  el.ocrRawDetails.hidden = !rawText;
  el.ocrRawDetails.open = false;
}

function showOcrSuccess(candidate, count, rawText) {
  el.ocrProgress.hidden = true;
  el.ocrResult.hidden = false;
  el.ocrTrigger.hidden = false;
  el.ocrResultText.classList.remove('is-error');
  const multipleText = count > 1 ? `（共 ${count} 个候选，已填入第 1 个）` : '';
  el.ocrResultText.textContent = `已填入 ${candidate}${multipleText}，请对照原图核对`;
  el.ocrRawText.textContent = rawText || '（无）';
  el.ocrRawDetails.hidden = false;
  el.ocrRawDetails.open = false;
}

async function recognizePass(worker, image, psm) {
  await worker.setParameters({
    tessedit_pageseg_mode: psm,
    tessedit_char_whitelist: OCR_WHITELIST,
    preserve_interword_spaces: '1',
  });
  return worker.recognize(image);
}

async function handleOcrFile(file) {
  if (!file) return;
  if (file.type && !file.type.startsWith('image/')) {
    resetOcrView();
    el.ocrResult.hidden = false;
    showOcrError('请选择 JPG、PNG 等图片文件');
    return;
  }
  if (state.ocrBusy) return;

  const previewUrl = URL.createObjectURL(file);
  setOcrBusy(true, previewUrl);
  progressSink = reportProgress;

  try {
    reportProgress('正在增强图片对比度…', 3);
    const image = await preprocessImage(file);
    reportProgress('正在准备识别引擎…', 4);
    const worker = await getOcrWorker();
    reportProgress('正在识别图片中的机器码…', 75);

    let result = await recognizePass(worker, image, '11');
    let candidates = candidateCodesFromOcr(result.data.text ?? '');

    if (candidates.length === 0) {
      reportProgress('首次未读到，正在换一种方式复核…', 88);
      result = await recognizePass(worker, image, '6');
      candidates = candidateCodesFromOcr(result.data.text ?? '');
    }

    const rawText = (result.data.text ?? '').trim();
    if (candidates.length === 0) {
      showOcrError('没有读到 16 位机器码。请让机器码占满画面、保持清晰后重拍。', rawText);
      return;
    }

    const candidate = candidates[0];
    el.input.value = candidate;
    updateOutput();
    reportProgress('识别完成', 100);
    showOcrSuccess(candidate, candidates.length, rawText);
    showToast('已识别机器码，注册码已生成');
  } catch (error) {
    const message = error instanceof Error ? error.message : '图片识别失败，请重新选择图片';
    showOcrError(message);
    if (ocrWorker) {
      const deadWorker = ocrWorker;
      ocrWorker = null;
      deadWorker.terminate().catch(() => {});
    }
  } finally {
    progressSink = null;
    state.ocrBusy = false;
    el.ocrTrigger.disabled = false;
    el.useExample.disabled = false;
    el.ocrZone.setAttribute('aria-busy', 'false');
  }
}

function handleOcrButton() {
  if (state.ocrBusy) return;
  el.ocrFile.value = '';
  el.ocrFile.click();
}

function bindEvents() {
  el.input.addEventListener('input', handleCodeInput);
  el.clearInput.addEventListener('click', () => {
    el.input.value = '';
    updateOutput();
    el.input.focus();
  });

  el.kindRadios.forEach((radio) => {
    radio.addEventListener('change', () => {
      if (radio.checked) setKind(radio.value);
    });
  });

  el.useExample.addEventListener('click', handleExample);
  el.copyButton.addEventListener('click', handleCopy);

  el.ocrTrigger.addEventListener('click', handleOcrButton);
  el.ocrRetry.addEventListener('click', handleOcrButton);
  el.ocrFile.addEventListener('change', () => {
    const file = el.ocrFile.files && el.ocrFile.files[0];
    if (file) handleOcrFile(file);
  });

  ['dragenter', 'dragover'].forEach((eventName) => {
    el.ocrZone.addEventListener(eventName, (event) => {
      event.preventDefault();
      if (!state.ocrBusy) el.ocrZone.classList.add('is-dragging');
    });
  });
  ['dragleave', 'dragend'].forEach((eventName) => {
    el.ocrZone.addEventListener(eventName, () => el.ocrZone.classList.remove('is-dragging'));
  });
  el.ocrZone.addEventListener('drop', (event) => {
    event.preventDefault();
    el.ocrZone.classList.remove('is-dragging');
    const file = event.dataTransfer?.files?.[0];
    if (file) handleOcrFile(file);
  });

  window.addEventListener('paste', (event) => {
    const items = [...(event.clipboardData?.items ?? [])];
    const imageItem = items.find((item) => item.kind === 'file' && item.type.startsWith('image/'));
    if (!imageItem) return;
    const file = imageItem.getAsFile();
    if (file) {
      event.preventDefault();
      handleOcrFile(file);
    }
  });
}

function init() {
  bindEvents();
  setKind('main');
  el.ocrFile.setAttribute('capture', 'environment');
}

init();
