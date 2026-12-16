# Shiva Blog CMS Security Specification (Phase 0 TDD)

## 1. Data Invariants
1. **User Profiles (`/users/{userId}`)**: Owner-only (`request.auth.uid == userId` and `email_verified == true`), cannot self-escalate roles or alter `uid`/`email`/`createdAt`.
2. **CMS Role Directory (`/cms_roles/{userId}`)**:
   - Bootstrap Administrator is fixed to `shivaaydon9819@gmail.com` (`email_verified == true`).
   - Any other user self-registering in `/cms_roles/{uid}` is strictly restricted to `role == 'contributor'`.
   - Only verified Administrators can assign `editor` or `administrator` roles.
3. **CMS Articles (`/cms_articles/{articleId}`)**:
   - `ownerId` is immutable and must match `request.auth.uid` on creation.
   - Contributors can only create/edit articles in `draft` or `pending` status (or edit their own `rejected` articles back to `draft`/`pending`) and can never set `published`, `scheduled`, `private`, or `rejected` statuses, nor tamper with `reviewerId` or `rejectionReason`.
   - Only verified Administrators and Editors (`isCmsReviewer()`) can approve/publish, reject with reason, or manage all articles.
   - Only owners of `draft` articles or Administrators can delete articles.
   - Every list query requires `resource.data.ownerId == request.auth.uid || isCmsReviewer()` (no blanket signed-in reads).
4. **CMS Media (`/cms_media/{mediaId}`)**: Only owner or Reviewer can read; MIME types restricted to `image/jpeg`, `image/png`, `image/webp`, `image/gif`; `sizeBytes <= 5242880`.
5. **CMS Notifications (`/cms_notifications/{notifId}`)**: Scoped to `recipientUid == request.auth.uid` or `targetRole == 'reviewer'` for verified reviewers.
6. **CMS Audit Logs (`/cms_audit_logs/{logId}`)**: Append-only (`update`/`delete` permanently denied); readable only by Administrators (`isCmsAdmin()`).

## 2. "Dirty Dozen" Adversarial Payloads (Expected: PERMISSION_DENIED)
1. **Role Self-Escalation**: Non-admin creates `/cms_roles/{uid}` with `role: "administrator"`.
2. **Role Spoof via Unverified Email**: Token has `email: "shivaaydon9819@gmail.com"` with `email_verified: false`.
3. **Contributor Direct Publish**: Contributor creates `/cms_articles/a1` with `status: "published"`.
4. **Contributor Status Hijack on Update**: Contributor updates their `pending` article to `status: "published"`.
5. **Contributor Editing Another User's Draft**: Contributor A updates Contributor B's `/cms_articles/b1`.
6. **Contributor Deleting Published Article**: Contributor deletes `/cms_articles/pub1` where `status == "published"`.
7. **Shadow Ghost Field Injection**: User creates `/cms_articles/a2` with extra field `isFeaturedOverride: true`.
8. **ID Poisoning**: User writes `/cms_articles/` with a 200-char or `../escape` document ID.
9. **Timestamp Forgery**: User submits `createdAt` or `updatedAt` != `request.time`.
10. **Unbounded Array / DoW Attack**: User submits `tagNames` with 50 strings or 100KB title.
11. **Executable Media Upload**: User writes `/cms_media/m1` with `mimeType: "application/x-php"` or `sizeBytes: 20000000`.
12. **Audit Log Tampering / Non-Admin Read**: Contributor reads or updates `/cms_audit_logs/log1`.
