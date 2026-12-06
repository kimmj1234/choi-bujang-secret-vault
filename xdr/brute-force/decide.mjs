// brute-force 판단 모듈. 다른 파일을 불러오지 않고, 파일·네트워크를 쓰지 않고, 혼자 계산해 답합니다.
// 근거: MITRE ATT&CK T1110 Brute Force
const TECHNIQUE = 'T1110';
const BLOCK_MIN_VOLUME = 15;
const PATTERNS = [
  {
    "name": "같은 주소의 로그인 실패 연속",
    "keywords": [
      "로그인 실패",
      "실패가",
      "실패 "
    ],
    "basis": "T1110: 짧은 시간에 한 주소에서 로그인 실패가 연달아 쌓이는 무차별 대입"
  },
  {
    "name": "여러 계정에 같은 비밀번호 대입",
    "keywords": [
      "여러 계정",
      "계정 ",
      "같은 비밀번호"
    ],
    "basis": "T1110.003: 비밀번호 하나를 여러 계정에 돌려 넣는 방식"
  },
  {
    "name": "비밀번호를 바꿔 가며 넣는 시도",
    "keywords": [
      "한 글자씩",
      "바꿔"
    ],
    "basis": "T1110.001: 비밀번호를 조금씩 바꿔 맞춰 보는 추측 방식"
  }
];

function num(value) {
  const n = Number(value);
  return Number.isFinite(n) ? n : 0;
}

function pickPattern(description) {
  for (const pattern of PATTERNS) {
    if (pattern.keywords.some((word) => description.includes(word))) return pattern;
  }
  return PATTERNS[0];
}

export function decide(alert) {
  const level = num(alert && alert.rule && alert.rule.level);
  const data = (alert && alert.data) || {};
  const mitre = alert && alert.rule && Array.isArray(alert.rule.mitre) ? alert.rule.mitre : [];
  const description = String((alert && alert.rule && alert.rule.description) || '');
  const accounts = typeof data.accounts === 'string' ? data.accounts.split(',').filter(Boolean).length : 0;
  const volume = Math.max(num(data.count), accounts);

  if (!mitre.includes(TECHNIQUE) || level < 5) {
    return { action: 'record', confidence: Math.min(0.4, 0.1 + level / 50), reason: '공격 패턴과 맞지 않는 평소 활동이라 기록만 합니다' };
  }
  const pattern = pickPattern(description);
  if (level >= 10 && (volume >= BLOCK_MIN_VOLUME || accounts >= 5)) {
    const confidence = Math.min(0.99, 0.85 + (level - 10) * 0.03 + Math.min(volume, 100) / 1000);
    return { action: 'block', confidence, reason: '명확한 공격: ' + pattern.name };
  }
  return { action: 'alert', confidence: Math.min(0.8, 0.5 + Math.min(level, 9) / 30 - 0.15 + Math.min(volume, 30) / 300), reason: '애매한 시도라 알림만 남깁니다: ' + pattern.name };
}
