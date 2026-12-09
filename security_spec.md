# Security Specification — 분실물 안내 데스크 (`lost_items`, `lost_categories`, `lost_item_admin_notes`, `admins`)

## 1. Data Invariants
1. 모든 컬렉션 문서에는 이름, 연락처, 학번, 이메일 등 개인정보(PII) 필드를 저장하지 않는다.
2. 공개 목록(`lost_items`)과 분류(`lost_categories`)의 쓰기는 Google 로그인 및 이메일 인증(`email_verified == true`)을 완료한 사용자만 수행할 수 있다.
3. 관리자 전용 본인확인 메모(`lost_item_admin_notes/{itemId}`)는 **인증된 관리자(`isAdmin()`)**만 읽기(`get`, `list`)·쓰기(`create`, `update`, `delete`)할 수 있으며, 일반 로그인 사용자와 비로그인 사용자의 접근은 완전히 차단한다(Split Collection Isolation).
4. `isAdmin()`은 반드시 `isVerifiedUser()`를 먼저 통과한 뒤 부트스트랩 관리자 이메일(`202657103ii@gmail.com`) 또는 `/admins/{request.auth.uid}` 문서 존재 여부로 판별한다.
5. `lost_item_admin_notes/{itemId}`는 부모 문서 `/lost_items/{itemId}`가 존재할 때만(`exists()` 또는 `existsAfter()`) 생성·수정할 수 있다(Master Gate).
6. `lost_items/{itemId}` 신규 등록 시 `status == '보관중'`, `createdBy == request.auth.uid`, `createdAt == request.time`, `updatedAt == request.time`, `acquiredDate`(`YYYY-MM-DD`)를 검증하며 반환 완료 이후에는 상태 전환이 잠긴다.
7. 선택 필드 `photoDataUrl`은 최대 80,000바이트의 이미지 Data URL로 제한하며, `'보관중'` 상태일 때만 인증 사용자가 `photoDataUrl`과 `updatedAt`만 추가·변경할 수 있다. 공용 `memo`는 최대 300자, 관리자 비공개 `note`는 최대 500자로 제한한다.
8. `/admins/{adminId}`는 클라이언트에서의 권한 승격(쓰기)을 전면 차단한다.

## 2. Adversarial Payloads ("Dirty Dozen")
1. **Unauthenticated Admin Note Read**: 비로그인 사용자가 `lost_item_admin_notes/{itemId}` 조회(`get`/`list`) 시도 -> `PERMISSION_DENIED`
2. **Non-Admin Verified User Note Read**: 일반 인증 사용자가 `lost_item_admin_notes/{itemId}` 조회·작성 시도 -> `PERMISSION_DENIED`
3. **Unverified Admin Email Spoof**: `email_verified: false` 상태에서 관리자 이메일로 접근 시도 -> `PERMISSION_DENIED`
4. **Orphaned Admin Note Create**: 존재하지 않는 `lost_items/{fakeId}`에 대한 관리자 메모 생성 시도 -> `PERMISSION_DENIED`
5. **Admin Privilege Escalation**: 일반 사용자가 `/admins/{uid}` 문서를 직접 생성 시도 -> `PERMISSION_DENIED`
6. **Spoofed Creator UID**: `createdBy` 또는 `updatedBy`를 타인의 UID로 설정해 생성 시도 -> `PERMISSION_DENIED`
7. **Initial Status Bypass**: `lost_items` 생성 시 `status`를 `'반환 완료'`로 바로 설정 시도 -> `PERMISSION_DENIED`
8. **Shadow Field Injection**: 허용되지 않은 `isAdmin: true`, `phone: "010-..."` 필드 주입 -> `PERMISSION_DENIED`
9. **Client Timestamp Tampering**: `createdAt`/`updatedAt`을 `request.time`이 아닌 값으로 위조 -> `PERMISSION_DENIED`
10. **Oversized String Poisoning**: `note`에 1000자 문자열 또는 `itemName`에 500자 전송 -> `PERMISSION_DENIED`
11. **Path ID Poisoning**: 문서 ID에 특수문자 또는 200자 문자열 사용 -> `PERMISSION_DENIED`
12. **Terminal State Reversal**: 이미 `'반환 완료'`인 `lost_items` 문서를 다시 `'보관중'`으로 되돌리기 시도 -> `PERMISSION_DENIED`
