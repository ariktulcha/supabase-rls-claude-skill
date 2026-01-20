# RLS Security Audit Checklist

Use this checklist when auditing existing RLS policies. Each check includes severity, detection method, and remediation.

---

## Critical Checks (Must Fix)

### 1. RLS Not Enabled

**Severity**: 🔴 CRITICAL
**Risk**: All data is exposed to anyone with database access
**CVSS-like Score**: 10/10

**Detection**:
```sql
SELECT schemaname, tablename, rowsecurity
FROM pg_tables
WHERE schemaname = 'public'
AND rowsecurity = false;
```

**Remediation**:
```sql
ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY;
ALTER TABLE {table_name} FORCE ROW LEVEL SECURITY;
```

---

### 2. RLS Enabled But Not Forced

**Severity**: 🔴 CRITICAL
**Risk**: Table owners bypass RLS policies
**Description**: If `FORCE ROW LEVEL SECURITY` is not set, the table owner role can bypass all policies.

**Detection**:
```sql
SELECT relname, relrowsecurity, relforcerowsecurity
FROM pg_class
WHERE relnamespace = 'public'::regnamespace
AND relrowsecurity = true
AND relforcerowsecurity = false;
```

**Remediation**:
```sql
ALTER TABLE {table_name} FORCE ROW LEVEL SECURITY;
```

---

### 3. Missing Policies for Operations

**Severity**: 🔴 CRITICAL
**Risk**: Operations without policies = full access for that operation
**Description**: If RLS is enabled but no policy exists for SELECT, anyone can read all data.

**Detection**:
```sql
-- Tables with RLS but missing policies for specific operations
WITH table_policies AS (
  SELECT
    tablename,
    array_agg(DISTINCT cmd) as operations
  FROM pg_policies
  WHERE schemaname = 'public'
  GROUP BY tablename
)
SELECT
  t.tablename,
  CASE WHEN 'r' = ANY(tp.operations) THEN '✓' ELSE '✗' END as select_policy,
  CASE WHEN 'a' = ANY(tp.operations) THEN '✓' ELSE '✗' END as insert_policy,
  CASE WHEN 'w' = ANY(tp.operations) THEN '✓' ELSE '✗' END as update_policy,
  CASE WHEN 'd' = ANY(tp.operations) THEN '✓' ELSE '✗' END as delete_policy
FROM pg_tables t
LEFT JOIN table_policies tp ON t.tablename = tp.tablename
WHERE t.schemaname = 'public'
AND t.rowsecurity = true;
```

**Remediation**: Create policies for all required operations.

---

### 4. Missing USING Clause

**Severity**: 🔴 CRITICAL
**Risk**: SELECT/UPDATE/DELETE without USING allows access to all rows

**Detection**: Manual inspection - look for policies without USING:
```sql
SELECT policyname, tablename, cmd, qual
FROM pg_policies
WHERE schemaname = 'public'
AND qual IS NULL
AND cmd IN ('r', 'w', 'd');  -- SELECT, UPDATE, DELETE
```

**Remediation**: Add appropriate USING clause to filter rows.

---

### 5. Missing WITH CHECK Clause on INSERT/UPDATE

**Severity**: 🔴 CRITICAL
**Risk**: Users can insert/update rows with arbitrary values
**Description**: Without WITH CHECK, users can set `user_id` to any value, effectively creating data for other users.

**Detection**:
```sql
SELECT policyname, tablename, cmd, with_check
FROM pg_policies
WHERE schemaname = 'public'
AND with_check IS NULL
AND cmd IN ('a', 'w');  -- INSERT, UPDATE
```

**Remediation**:
```sql
-- Bad: No WITH CHECK
CREATE POLICY "..." ON posts FOR INSERT
TO authenticated;  -- DANGEROUS!

-- Good: WITH CHECK validates inserted data
CREATE POLICY "..." ON posts FOR INSERT
TO authenticated
WITH CHECK (auth.uid() = user_id);
```

---

### 6. UPDATE Without Matching WITH CHECK

**Severity**: 🔴 CRITICAL
**Risk**: Users can "steal" rows by updating user_id to their own
**Description**: If USING allows access but WITH CHECK doesn't validate user_id, users can change ownership.

**Example Vulnerability**:
```sql
-- VULNERABLE: Can update user_id
CREATE POLICY "..." ON posts FOR UPDATE
USING (auth.uid() = user_id);
-- Missing WITH CHECK!

-- Attack:
UPDATE posts SET user_id = 'my-id' WHERE id = 'victim-post-id';
-- Now the attacker owns the post!
```

**Detection**: Compare USING and WITH CHECK clauses manually.

**Remediation**:
```sql
CREATE POLICY "..." ON posts FOR UPDATE
USING (auth.uid() = user_id)
WITH CHECK (auth.uid() = user_id);  -- Prevent changing user_id
```

---

### 7. No auth.uid() Validation

**Severity**: 🔴 CRITICAL
**Risk**: Policies don't verify user identity
**Description**: Policies that don't check auth.uid() may allow cross-user access.

**Detection**: Search for policies without `auth.uid()`:
```sql
SELECT policyname, tablename, qual, with_check
FROM pg_policies
WHERE schemaname = 'public'
AND (qual NOT LIKE '%auth.uid()%' OR qual IS NULL)
AND roles @> ARRAY['authenticated']::name[];
```

**Remediation**: Add `auth.uid()` checks to policies for user-owned data.

---

### 8. Role Escalation Vulnerability

**Severity**: 🔴 CRITICAL
**Risk**: Users can promote themselves to admin
**Description**: If users can update their own profile row including the `role` field.

**Example Vulnerability**:
```sql
-- VULNERABLE: Users can change their own role
CREATE POLICY "Users update own profile"
ON profiles FOR UPDATE
USING (auth.uid() = id)
WITH CHECK (auth.uid() = id);

-- Attack:
UPDATE profiles SET role = 'admin' WHERE id = auth.uid();
```

**Detection**: Check if profiles/users table allows role field updates.

**Remediation**:
```sql
-- Option A: Separate policy that excludes role column
-- (Requires column-level security or application logic)

-- Option B: Check that role isn't being changed
CREATE POLICY "Users update own profile"
ON profiles FOR UPDATE
USING (auth.uid() = id)
WITH CHECK (
  auth.uid() = id
  AND role = (SELECT role FROM profiles WHERE id = auth.uid())
);

-- Option C: Use a database trigger to prevent role changes
CREATE OR REPLACE FUNCTION prevent_role_change()
RETURNS TRIGGER AS $$
BEGIN
  IF OLD.role IS DISTINCT FROM NEW.role THEN
    RAISE EXCEPTION 'Role cannot be changed via direct update';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER protect_role
BEFORE UPDATE ON profiles
FOR EACH ROW
EXECUTE FUNCTION prevent_role_change();
```

---

## High Severity Checks

### 9. Unprotected Related Tables

**Severity**: 🟠 HIGH
**Risk**: Data leaks through joins to unprotected tables
**Description**: RLS doesn't automatically apply to joined tables.

**Example Vulnerability**:
```sql
-- posts table is protected
-- comments table has NO RLS

-- Attack: Access post content via comments
SELECT c.*, p.content as post_content
FROM comments c
JOIN posts p ON c.post_id = p.id;
-- Returns ALL posts via the join!
```

**Detection**: Find tables without RLS that reference protected tables:
```sql
-- Tables with foreign keys to RLS-protected tables
SELECT
  tc.table_name as unprotected_table,
  ccu.table_name as protected_table,
  pg_class.relrowsecurity
FROM information_schema.table_constraints tc
JOIN information_schema.constraint_column_usage ccu
  ON tc.constraint_name = ccu.constraint_name
JOIN pg_class ON pg_class.relname = tc.table_name
WHERE tc.constraint_type = 'FOREIGN KEY'
AND tc.table_schema = 'public'
AND pg_class.relrowsecurity = false;
```

**Remediation**: Enable RLS on all related tables with matching policies.

---

### 10. Dangerous SECURITY DEFINER Functions

**Severity**: 🟠 HIGH
**Risk**: Functions bypass RLS with elevated privileges
**Description**: SECURITY DEFINER functions run as the function owner, bypassing RLS.

**Detection**:
```sql
SELECT proname, prosecdef
FROM pg_proc
WHERE prosecdef = true
AND pronamespace = 'public'::regnamespace;
```

**Audit Questions**:
- Does the function need SECURITY DEFINER?
- Does it properly validate inputs?
- Can it be exploited to access unauthorized data?

**Remediation**:
```sql
-- Change to SECURITY INVOKER (default)
ALTER FUNCTION function_name SECURITY INVOKER;

-- Or if DEFINER is needed, add explicit checks
CREATE OR REPLACE FUNCTION get_user_data(target_user_id UUID)
RETURNS TABLE(...) AS $$
BEGIN
  -- Explicit permission check
  IF target_user_id != auth.uid() THEN
    RAISE EXCEPTION 'Access denied';
  END IF;

  RETURN QUERY SELECT ...;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;
```

---

### 11. Overly Permissive Anonymous Access

**Severity**: 🟠 HIGH
**Risk**: Unintended data exposure to unauthenticated users

**Detection**:
```sql
SELECT policyname, tablename, cmd, qual
FROM pg_policies
WHERE schemaname = 'public'
AND 'anon' = ANY(roles);
```

**Audit Questions**:
- Is anonymous access intentional?
- What data can anon users access?
- Are there rate limits in place?

---

## Medium Severity Checks

### 12. Policy Type Misuse (PERMISSIVE vs RESTRICTIVE)

**Severity**: 🟡 MEDIUM
**Risk**: Unexpected policy combinations
**Description**:
- PERMISSIVE policies OR together (any match = access)
- RESTRICTIVE policies AND with other policies (must match)

**Example Issue**:
```sql
-- These two PERMISSIVE policies OR together
CREATE POLICY "users_own" ON posts FOR SELECT USING (auth.uid() = user_id);
CREATE POLICY "public_posts" ON posts FOR SELECT USING (is_public = true);
-- Result: Users see own posts OR public posts (probably intended)

-- But if you want "only own posts AND must be active":
CREATE POLICY "users_own" ON posts FOR SELECT USING (auth.uid() = user_id);
CREATE POLICY "active_only" ON posts FOR SELECT AS RESTRICTIVE USING (is_active = true);
-- Result: Own posts AND active
```

**Detection**:
```sql
SELECT policyname, tablename, permissive
FROM pg_policies
WHERE schemaname = 'public'
ORDER BY tablename, permissive;
```

---

### 13. Hardcoded IDs in Policies

**Severity**: 🟡 MEDIUM
**Risk**: Policies break when IDs change, security by obscurity

**Detection**: Search for UUID patterns in policies:
```sql
SELECT policyname, qual, with_check
FROM pg_policies
WHERE qual ~ '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
   OR with_check ~ '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
```

**Remediation**: Use dynamic checks instead of hardcoded values.

---

### 14. Complex Subqueries Without Indexes

**Severity**: 🟡 MEDIUM
**Risk**: Performance degradation under load

**Example**:
```sql
-- This runs for EVERY row checked
CREATE POLICY "team_access" ON documents FOR SELECT
USING (
  EXISTS (
    SELECT 1 FROM team_members
    WHERE team_id = documents.team_id
    AND user_id = auth.uid()
  )
);
-- Need index on team_members(team_id, user_id)
```

**Remediation**:
```sql
CREATE INDEX idx_team_members_lookup
ON team_members(team_id, user_id);
```

---

## Low Severity / Info

### 15. No Policy Names or Poor Naming

**Severity**: 🟢 INFO
**Risk**: Difficult to audit and debug

**Detection**:
```sql
SELECT policyname, tablename
FROM pg_policies
WHERE policyname ~ '^[a-z0-9_]+$'  -- Generic names
   OR length(policyname) < 10;
```

**Recommendation**: Use descriptive names like:
- `"authenticated_users_view_own_posts"`
- `"team_members_can_edit_team_documents"`

---

### 16. Service Role Dependencies

**Severity**: 🟢 INFO
**Description**: Identify where application relies on service_role to bypass RLS

**Audit Questions**:
- Where is service_role used in the application?
- Could those operations be done with RLS-aware queries?
- Are service_role credentials properly secured?

---

## Audit Report Template

```markdown
# RLS Security Audit Report

**Table**: {table_name}
**Date**: {date}
**Auditor**: Supabase RLS Architect

## Executive Summary

| Category | Count |
|----------|-------|
| 🔴 Critical | X |
| 🟠 High | X |
| 🟡 Medium | X |
| 🟢 Info | X |

**Security Score**: X/10

## Findings

### Critical

#### [C1] {Finding Title}
- **Check**: #{check_number}
- **Evidence**: {code or query result}
- **Risk**: {description}
- **Remediation**: {fix with code}

### High

...

### Medium

...

### Info

...

## Passed Checks

- ✅ RLS is enabled
- ✅ RLS is forced
- ✅ All operations have policies
- ...

## Recommendations

1. {Priority recommendation}
2. ...

## Appendix: All Policies

| Policy Name | Table | Operation | USING | WITH CHECK |
|-------------|-------|-----------|-------|------------|
| ... | ... | ... | ... | ... |
```

---

## Quick Audit Commands

```sql
-- 1. List all tables and RLS status
SELECT schemaname, tablename, rowsecurity
FROM pg_tables
WHERE schemaname = 'public'
ORDER BY rowsecurity, tablename;

-- 2. List all policies
SELECT tablename, policyname, permissive, roles, cmd, qual, with_check
FROM pg_policies
WHERE schemaname = 'public'
ORDER BY tablename, policyname;

-- 3. Find tables with RLS but no policies
SELECT t.tablename
FROM pg_tables t
LEFT JOIN pg_policies p ON t.tablename = p.tablename
WHERE t.schemaname = 'public'
AND t.rowsecurity = true
AND p.policyname IS NULL;

-- 4. Find SECURITY DEFINER functions
SELECT proname, prosrc
FROM pg_proc
WHERE prosecdef = true
AND pronamespace = 'public'::regnamespace;

-- 5. Test policy as specific user
SET LOCAL ROLE authenticated;
SET LOCAL request.jwt.claims = '{"sub": "user-uuid-here"}';
SELECT * FROM {table_name};
RESET ROLE;
```
