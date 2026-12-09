# Security Specification — 분실물 안내 데스크 (`lost_items`, `lost_categories`)

## 1. Data Invariants
1. `lost_items/{itemId}` 및 `lost_categories/{categoryId}` 문서에는 이름, 연락처, 학번, 이메일 등 개인정보(PII) 필드를 저장하지 않는다.
2. 모든 쓰기(`create`, `update`, `delete`)는 Google 로그인 및 이메일 인증(`email_verified == true`)을 완료한 사용자만 수행할 수 있다.
3. 신규 등록 시 `status`는 반드시 `'보관중'`이어야 하며 `createdBy == request.auth.uid`, `createdAt == request.time`, `updatedAt == request.time`을 만족해야 한다.
4. 상태 전환(`update`)은 `existing().status == '보관중'`인 문서에 대해서만 `'반환 완료'`로 1회 전환할 수 있으며, `status`, `returnedBy`, `updatedAt` 외 필드는 변경할 수 없다(Terminal State Lock).
5. `itemName`(1~80자), `foundLocation`(1~100자), `category`(1~30자 문자열), `acquiredDate`(`YYYY-MM-DD`, 10자), 문서 ID(`^[a-zA-Z0-9_\-]+$`, <=128자) 검증을 통해 리소스 중독 및 섀도우 필드를 차단한다.
6. 문서 삭제(`delete`)는 `lost_items`에 한해 Google 로그인 및 이메일 인증을 완료한 사용자에게만 허용한다.
7. 선택 필드 `photoDataUrl`은 `data:image/(jpeg|webp|png);base64,...` 형식 및 80,000바이트 이하로 제한하며 생성 후 수정할 수 없다.
8. 선택 필드 `memo`는 300자 이하 문자열로 제한하며, `'보관중'` 상태일 때만 인증 사용자가 `memo`와 `updatedAt`만 수정할 수 있다.
9. `lost_categories/{categoryId}`는 `name`(1~30자), `createdBy == request.auth.uid`, `createdAt == request.time`을 검증하며 생성 후 수정·삭제는 차단한다.

## 2. Adversarial Payloads ("Dirty Dozen")
1. **Unauthenticated Create**: 비로그인 사용자가 `lost_items/doc1` 또는 `lost_categories/cat1` 생성 시도 -> `PERMISSION_DENIED`
2. **Unverified Email Create**: `email_verified: false` 토큰으로 생성 시도 -> `PERMISSION_DENIED`
3. **Spoofed Creator UID**: `createdBy`를 타인의 UID로 설정해 생성 시도 -> `PERMISSION_DENIED`
4. **Initial Status Bypass**: 생성 시 `status`를 `'반환 완료'`로 바로 설정 시도 -> `PERMISSION_DENIED`
5. **Shadow Field Injection**: 생성 시 `isAdmin: true` 또는 `phone: "010-..."` 추가 -> `PERMISSION_DENIED`
6. **Client Timestamp Tampering**: `createdAt`을 `request.time`이 아닌 과거/미래 시각으로 위조 -> `PERMISSION_DENIED`
7. **Oversized String Poisoning**: `itemName` 500자 또는 `category`/`name` 100자 문자열 전송 -> `PERMISSION_DENIED`
8. **Malformed Acquired Date**: `acquiredDate`에 `YYYY-MM-DD` 형식이 아닌 문자열 전송 -> `PERMISSION_DENIED`
9. **Path ID Poisoning**: 문서 ID에 특수문자 또는 200자 문자열 사용 -> `PERMISSION_DENIED`
10. **Field Tampering on Update**: 반환 처리 시 `itemName`, `foundLocation`, `acquiredDate`, `createdBy` 변경 시도 -> `PERMISSION_DENIED`
11. **Terminal State Reversal**: 이미 `'반환 완료'`인 문서를 다시 `'보관중'`으로 되돌리기 시도 -> `PERMISSION_DENIED`
12. **Unauthenticated Delete**: 비로그인 사용자가 `lost_items/{itemId}` 삭제 시도 -> `PERMISSION_DENIED`
