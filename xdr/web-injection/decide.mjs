// web-injection 판단 모듈. 다른 파일을 불러오지 않고, 파일·네트워크를 쓰지 않고, 혼자 계산해 답합니다.
// 근거: MITRE ATT&CK T1190 Exploit Public-Facing Application
const TECHNIQUE = 'T1190';
const BLOCK_MIN_VOLUME = 8;
const PATTERNS = [
  {
    "name": "SQL 구문 주입 표기 반복",
    "keywords": [
      "SQL",
      "데이터베이스"
    ],
    "basis": "T1190: 공개 웹 입력칸에 조회 구문을 이어 붙여 반복 요청"
  },
  {
    "name": "스크립트 삽입 표기 반복",
    "keywords": [
      "스크립트"
    ],
    "basis": "T1190: 공개 웹 입력칸에 스크립트 표식을 반복해 넣는 요청"
  },
  {
    "name": "경로 이탈 표기 반복",
    "keywords": [
      "경로",
      "거슬러"
    ],
    "basis": "T1190: 상위 경로로 거슬러 올라가는 표기를 반복하는 요청"
  },
  {
    "name": "명령 구분자 표기 반복",
    "keywords": [
      "명령",
      "구분자"
    ],
    "basis": "T1190: 명령 구분 문자를 이어 붙이는 연속 요청"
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
