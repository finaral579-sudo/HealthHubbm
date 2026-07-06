# Security Specification: Sanjeevani App

## 1. Data Invariants
- A user can only access, create, read, update, or delete data belonging to their own `userId` path (Zero-Trust isolation).
- Document paths must be validated to prevent ID injection.
- Updated fields must be strictly validated. For example, `createdAt` is immutable.
- A user cannot spoof their identity or edit another user's records.

## 2. The "Dirty Dozen" Payloads (Malicious Write Attempts)
1. **Unauthenticated Write**: Creating a reminder without a valid Firebase Auth session. (Result: PERMISSION_DENIED)
2. **Path Traversal / Cross-User Access**: User `A` attempts to read `/users/B/familyMembers/member1`. (Result: PERMISSION_DENIED)
3. **Identity Spoofing**: User `A` attempts to write an appointment in their path but sets the `memberId` to a patient that doesn't exist or isn't part of their family. (Result: PERMISSION_DENIED)
4. **Field Injection (Shadow Fields)**: Attempting to update a reminder with an injected field `isAdmin: true`. (Result: PERMISSION_DENIED)
5. **Immutable Field Mutation**: User attempts to update `createdAt` timestamp of an appointment. (Result: PERMISSION_DENIED)
6. **Future-dated Timestamp / Client Spoofing**: Sending client-generated `updatedAt` instead of `request.time` server timestamp. (Result: PERMISSION_DENIED)
7. **Negative Values / Range Exhaustion**: Setting `age` in a family member document to `-5` or `1000`. (Result: PERMISSION_DENIED)
8. **Malicious ID Injection**: Creating a document with a 50KB alphanumeric string as ID to cause Denial of Wallet. (Result: PERMISSION_DENIED)
9. **State Bypass**: Directly changing lab report status to "ready" without proper authorization. (Result: PERMISSION_DENIED)
10. **Array Overrun**: Sending an array of 5000 vital metrics to overflow Firestore document size. (Result: PERMISSION_DENIED)
11. **Spoofed Email Claims**: Attempting to read admin fields using unverified or spoofed email addresses. (Result: PERMISSION_DENIED)
12. **Wrong Type Insertion**: Injecting a string for a field that expects a number (e.g. `age: "old"`). (Result: PERMISSION_DENIED)

## 3. Test Runner Definition
These invariants will be validated by the security rules in `firestore.rules` which deny any cross-user access, check exact field schema, and enforce type safety.
