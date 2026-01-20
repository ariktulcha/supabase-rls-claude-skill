# Common RLS Vulnerabilities

This document catalogs real-world RLS vulnerabilities, their exploitation techniques, and fixes. Learn from others' mistakes.

---

## Vulnerability 1: The Row Stealing Attack

**Category**: UPDATE without proper WITH CHECK
**Severity**: 🔴 CRITICAL
**Prevalence**: Very Common

### The Vulnerable Code

```sql
-- Developer thinks: "Users can only update their own posts"
CREATE POLICY "update_own_posts" ON posts
FOR UPDATE
TO authenticated
USING (auth.uid() = user_id);

-- Missing: WITH CHECK clause!
```

### The Attack

```sql
-- Attacker knows post ID 'abc-123' belongs to victim
UPDATE posts
SET user_id = auth.uid(), content = 'Hacked!'
WHERE id = 'abc-123';

-- USING clause: Does attacker own 'abc-123'? NO
-- But wait... what if the attacker FIRST updates a post they DO own?

-- Actually, the USING only checks existing rows.
-- The real attack is different:

-- Attacker can't UPDATE abc-123 directly (USING fails)
-- BUT if there's any row they CAN update:
UPDATE posts
SET id = 'abc-123'  -- Change primary key!
WHERE user_id = auth.uid();

-- Now they've "moved" their post to the victim's post ID
-- Depending on constraints, this might work
```

### The Real Danger

The actual vulnerability is simpler:

```sql
-- If USING passes (attacker's own row), they can set ANY values
UPDATE posts
SET user_id = 'victim-uuid'  -- Assign post to victim!
WHERE user_id = auth.uid()
AND id = 'my-post';

-- WITHOUT the WITH CHECK, this succeeds!
-- Now the attacker has created a post "owned" by victim
```

### The Fix

```sql
CREATE POLICY "update_own_posts" ON posts
FOR UPDATE
TO authenticated
USING (auth.uid() = user_id)
WITH CHECK (auth.uid() = user_id);  -- Critical!
```

---

## Vulnerability 2: The Silent Join Leak

**Category**: Unprotected related tables
**Severity**: 🔴 CRITICAL
**Prevalence**: Very Common

### The Setup

```sql
-- Protected table
ALTER TABLE secret_projects ENABLE ROW LEVEL SECURITY;
CREATE POLICY "view_own" ON secret_projects FOR SELECT
USING (auth.uid() = owner_id);

-- Unprotected audit log
CREATE TABLE project_audit_log (
  id SERIAL,
  project_id UUID REFERENCES secret_projects(id),
  action TEXT,
  details JSONB,  -- Contains project data!
  created_at TIMESTAMPTZ
);
-- Forgot to enable RLS!
```

### The Attack

```sql
-- Attacker can't access secret_projects directly
SELECT * FROM secret_projects;  -- Returns only their own

-- But audit log is wide open!
SELECT
  pal.details,
  pal.action,
  sp.id
FROM project_audit_log pal
LEFT JOIN secret_projects sp ON pal.project_id = sp.id;

-- Returns ALL audit entries including sensitive data from details JSONB!
```

### The Fix

```sql
ALTER TABLE project_audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE project_audit_log FORCE ROW LEVEL SECURITY;

CREATE POLICY "audit_follows_project_access" ON project_audit_log
FOR SELECT TO authenticated
USING (
  EXISTS (
    SELECT 1 FROM secret_projects
    WHERE id = project_audit_log.project_id
    AND owner_id = auth.uid()
  )
);
```

---

## Vulnerability 3: The Role Escalation

**Category**: Self-modifiable permissions
**Severity**: 🔴 CRITICAL
**Prevalence**: Common

### The Vulnerable Code

```sql
-- Profiles table with role field
CREATE TABLE profiles (
  id UUID PRIMARY KEY REFERENCES auth.users(id),
  email TEXT,
  role TEXT DEFAULT 'user',  -- 'user', 'moderator', 'admin'
  bio TEXT
);

-- "Users can update their own profile"
CREATE POLICY "update_own_profile" ON profiles
FOR UPDATE TO authenticated
USING (auth.uid() = id)
WITH CHECK (auth.uid() = id);
```

### The Attack

```sql
-- Regular user makes themselves admin
UPDATE profiles
SET role = 'admin'
WHERE id = auth.uid();

-- Now they have admin powers everywhere role is checked!
```

### The Fix

**Option A: Exclude role from updateable fields**

```sql
-- PostgreSQL doesn't support column-level RLS, so use a trigger:
CREATE OR REPLACE FUNCTION protect_role_field()
RETURNS TRIGGER AS $$
BEGIN
  -- Only allow role changes by admins
  IF NEW.role IS DISTINCT FROM OLD.role THEN
    IF NOT EXISTS (
      SELECT 1 FROM profiles
      WHERE id = auth.uid() AND role = 'admin'
    ) THEN
      RAISE EXCEPTION 'Cannot change role';
    END IF;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

CREATE TRIGGER protect_role
BEFORE UPDATE ON profiles
FOR EACH ROW EXECUTE FUNCTION protect_role_field();
```

**Option B: Policy that preserves role**

```sql
CREATE POLICY "update_own_profile" ON profiles
FOR UPDATE TO authenticated
USING (auth.uid() = id)
WITH CHECK (
  auth.uid() = id
  AND role = (SELECT role FROM profiles WHERE id = auth.uid())
);
```

**Option C: Separate table for roles**

```sql
-- User-editable profile
CREATE TABLE profiles (id, email, bio, avatar_url);

-- Admin-only roles table
CREATE TABLE user_roles (
  user_id UUID PRIMARY KEY REFERENCES auth.users(id),
  role TEXT DEFAULT 'user'
);

-- No UPDATE policy for user_roles to regular users
CREATE POLICY "admin_manages_roles" ON user_roles
FOR ALL TO authenticated
USING (
  EXISTS (SELECT 1 FROM user_roles WHERE user_id = auth.uid() AND role = 'admin')
);
```

---

## Vulnerability 4: The SECURITY DEFINER Bypass

**Category**: Overprivileged functions
**Severity**: 🔴 CRITICAL
**Prevalence**: Moderate

### The Vulnerable Code

```sql
-- Helper function to get user data
CREATE OR REPLACE FUNCTION get_user_by_email(email_input TEXT)
RETURNS TABLE (id UUID, email TEXT, role TEXT) AS $$
  SELECT id, email, role
  FROM profiles
  WHERE email = email_input;
$$ LANGUAGE sql SECURITY DEFINER;

-- Developer thought: "I need this for password reset feature"
-- Made it SECURITY DEFINER to bypass RLS
```

### The Attack

```sql
-- Any user can query any user's data!
SELECT * FROM get_user_by_email('admin@company.com');

-- Returns admin's profile including role
-- Even though RLS would normally block this
```

### The Fix

```sql
-- Option A: Use SECURITY INVOKER (default)
CREATE OR REPLACE FUNCTION get_user_by_email(email_input TEXT)
RETURNS TABLE (id UUID, email TEXT) AS $$
  SELECT id, email
  FROM profiles
  WHERE email = email_input;
$$ LANGUAGE sql SECURITY INVOKER;  -- RLS applies!

-- Option B: Add explicit authorization check
CREATE OR REPLACE FUNCTION get_user_by_email(email_input TEXT)
RETURNS TABLE (id UUID, email TEXT, role TEXT) AS $$
BEGIN
  -- Only admins can look up other users
  IF NOT EXISTS (
    SELECT 1 FROM profiles WHERE id = auth.uid() AND role = 'admin'
  ) THEN
    RAISE EXCEPTION 'Unauthorized';
  END IF;

  RETURN QUERY SELECT id, email, role
  FROM profiles WHERE email = email_input;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Option C: Limit return data
CREATE OR REPLACE FUNCTION get_user_public_profile(user_id_input UUID)
RETURNS TABLE (display_name TEXT, avatar_url TEXT) AS $$
  SELECT display_name, avatar_url  -- Only public fields!
  FROM profiles
  WHERE id = user_id_input;
$$ LANGUAGE sql SECURITY DEFINER;
```

---

## Vulnerability 5: The Boolean Blindness Attack

**Category**: Information disclosure via timing/boolean
**Severity**: 🟠 HIGH
**Prevalence**: Moderate

### The Vulnerable Code

```sql
-- Seems secure...
CREATE POLICY "view_published" ON articles
FOR SELECT TO anon
USING (status = 'published');

-- But there's a function that checks existence
CREATE OR REPLACE FUNCTION article_exists(article_id UUID)
RETURNS BOOLEAN AS $$
  SELECT EXISTS(SELECT 1 FROM articles WHERE id = article_id);
$$ LANGUAGE sql SECURITY DEFINER;  -- Bypasses RLS!
```

### The Attack

```sql
-- Attacker can enumerate all articles, even unpublished
SELECT article_exists('guessed-uuid-1');  -- true
SELECT article_exists('guessed-uuid-2');  -- false

-- Can probe for existence of draft/private articles
-- Can even brute-force sequential IDs if used
```

### The Fix

```sql
-- Remove SECURITY DEFINER or add RLS-aware check
CREATE OR REPLACE FUNCTION article_exists(article_id UUID)
RETURNS BOOLEAN AS $$
  SELECT EXISTS(
    SELECT 1 FROM articles
    WHERE id = article_id
    AND status = 'published'  -- Same check as RLS!
  );
$$ LANGUAGE sql SECURITY INVOKER;
```

---

## Vulnerability 6: The Aggregate Leak

**Category**: Data inference via aggregates
**Severity**: 🟡 MEDIUM
**Prevalence**: Moderate

### The Scenario

```sql
-- Users can only see their own salary
CREATE POLICY "view_own_salary" ON employees
FOR SELECT TO authenticated
USING (auth.uid() = user_id);

-- But there's a public stats view
CREATE VIEW department_stats AS
SELECT
  department,
  COUNT(*) as headcount,
  AVG(salary) as avg_salary,
  MAX(salary) as max_salary
FROM employees
GROUP BY department;

-- View is accessible to all!
GRANT SELECT ON department_stats TO authenticated;
```

### The Attack

```sql
-- Attacker can infer individual salaries
-- If Marketing department has headcount = 2
-- And attacker knows their own salary
-- They can calculate the other person's salary!

SELECT * FROM department_stats WHERE department = 'Marketing';
-- avg_salary = 75000, headcount = 2
-- Attacker salary = 50000
-- Other person = (75000 * 2) - 50000 = 100000
```

### The Fix

```sql
-- Option A: Require minimum group size
CREATE VIEW department_stats AS
SELECT
  department,
  COUNT(*) as headcount,
  CASE WHEN COUNT(*) >= 5 THEN AVG(salary) END as avg_salary
FROM employees
GROUP BY department;

-- Option B: Add RLS to the view (Postgres 15+)
ALTER VIEW department_stats OWNER TO authenticated;
-- Set appropriate policies

-- Option C: Use aggregation buckets
CREATE VIEW salary_bands AS
SELECT
  department,
  COUNT(*) FILTER (WHERE salary < 50000) as under_50k,
  COUNT(*) FILTER (WHERE salary BETWEEN 50000 AND 100000) as mid_range,
  COUNT(*) FILTER (WHERE salary > 100000) as over_100k
FROM employees
GROUP BY department;
```

---

## Vulnerability 7: The Permissive Policy Pitfall

**Category**: Policy logic misunderstanding
**Severity**: 🟡 MEDIUM
**Prevalence**: Common

### The Vulnerable Code

```sql
-- Developer wants: Only active users can access, AND only their own data
CREATE POLICY "active_users" ON user_data
FOR SELECT TO authenticated
USING (
  EXISTS (SELECT 1 FROM profiles WHERE id = auth.uid() AND is_active = true)
);

CREATE POLICY "own_data" ON user_data
FOR SELECT TO authenticated
USING (auth.uid() = user_id);
```

### The Problem

```sql
-- Both policies are PERMISSIVE (default)
-- They combine with OR, not AND!

-- Inactive user can still see their data because "own_data" passes
-- Even though they shouldn't have any access when inactive
```

### The Fix

```sql
-- Use RESTRICTIVE for the "must always be true" condition
CREATE POLICY "must_be_active" ON user_data
FOR SELECT TO authenticated
AS RESTRICTIVE  -- This ANDs with other policies
USING (
  EXISTS (SELECT 1 FROM profiles WHERE id = auth.uid() AND is_active = true)
);

CREATE POLICY "own_data" ON user_data
FOR SELECT TO authenticated
AS PERMISSIVE
USING (auth.uid() = user_id);

-- Now: (must_be_active) AND (own_data OR other_permissive_policies)
```

---

## Vulnerability 8: The Time-of-Check Time-of-Use (TOCTOU)

**Category**: Race condition
**Severity**: 🟡 MEDIUM
**Prevalence**: Rare

### The Scenario

```sql
-- Policy checks team membership
CREATE POLICY "team_access" ON documents
FOR SELECT TO authenticated
USING (
  EXISTS (
    SELECT 1 FROM team_members
    WHERE team_id = documents.team_id
    AND user_id = auth.uid()
  )
);

-- User is removed from team
DELETE FROM team_members WHERE user_id = 'target-user';

-- But user has active connection with cached claims...
```

### The Problem

If the application caches authentication state or uses JWTs with long expiry, users might retain access after removal.

### The Fix

```sql
-- Use real-time checks against the database, not cached values
-- Consider adding timestamp checks

CREATE POLICY "team_access_with_freshness" ON documents
FOR SELECT TO authenticated
USING (
  EXISTS (
    SELECT 1 FROM team_members
    WHERE team_id = documents.team_id
    AND user_id = auth.uid()
    AND (removed_at IS NULL OR removed_at > now())
  )
);

-- Also: Use short JWT expiry times
-- Also: Implement real-time subscription for permission changes
```

---

## Vulnerability 9: The Foreign Key Inference

**Category**: Information disclosure
**Severity**: 🟢 LOW
**Prevalence**: Common

### The Scenario

```sql
-- Comments reference posts
CREATE TABLE comments (
  id UUID PRIMARY KEY,
  post_id UUID REFERENCES posts(id),
  user_id UUID,
  content TEXT
);

-- Users can create comments on any post they can see
CREATE POLICY "insert_comments" ON comments
FOR INSERT TO authenticated
WITH CHECK (
  auth.uid() = user_id
  AND EXISTS (SELECT 1 FROM posts WHERE id = post_id)  -- Must be visible post
);
```

### The Attack

```sql
-- Attacker tries to add comment to private post
INSERT INTO comments (post_id, user_id, content)
VALUES ('private-post-uuid', auth.uid(), 'test');

-- If error = "violates foreign key constraint" → post doesn't exist
-- If error = "policy violation" → post EXISTS but is private

-- Attacker learns about existence of private posts!
```

### The Fix

```sql
-- Make error messages consistent (hard in Postgres)
-- Or use application layer to normalize errors

-- Better: Don't rely on FK constraints for security
CREATE POLICY "insert_comments" ON comments
FOR INSERT TO authenticated
WITH CHECK (
  auth.uid() = user_id
  -- Only allow if post is actually accessible to this user
  AND EXISTS (
    SELECT 1 FROM posts
    WHERE id = post_id
    AND (is_public = true OR author_id = auth.uid())
  )
);
```

---

## Vulnerability 10: The RLS Bypass via RPC

**Category**: Application architecture flaw
**Severity**: 🔴 CRITICAL
**Prevalence**: Common

### The Vulnerable Code

```sql
-- RLS is perfectly configured on all tables
-- But there's an RPC function...

CREATE OR REPLACE FUNCTION get_all_users()
RETURNS TABLE (id UUID, email TEXT, role TEXT) AS $$
  SELECT id, email, role FROM profiles;
$$ LANGUAGE sql;

-- And in Supabase dashboard, it's exposed via REST API
-- Function runs as postgres role, bypassing RLS!
```

### The Fix

```sql
-- Option A: Set proper search_path and use SECURITY INVOKER
CREATE OR REPLACE FUNCTION get_all_users()
RETURNS TABLE (id UUID, email TEXT, role TEXT)
SECURITY INVOKER
SET search_path = public
AS $$
  SELECT id, email, role FROM profiles;
$$ LANGUAGE sql;

-- Option B: Explicitly apply permission logic
CREATE OR REPLACE FUNCTION get_visible_users()
RETURNS TABLE (id UUID, email TEXT) AS $$
  SELECT id, email
  FROM profiles
  WHERE id = auth.uid()  -- Only own profile
     OR EXISTS (         -- Or if admin
       SELECT 1 FROM profiles
       WHERE id = auth.uid() AND role = 'admin'
     );
$$ LANGUAGE sql SECURITY INVOKER;
```

---

## Summary: Golden Rules to Avoid Vulnerabilities

1. **Always use WITH CHECK** on INSERT and UPDATE policies
2. **Enable RLS on ALL tables** that contain user data or reference protected data
3. **Avoid SECURITY DEFINER** unless absolutely necessary, and add explicit checks if used
4. **Understand PERMISSIVE vs RESTRICTIVE** policy combination logic
5. **Protect role/permission fields** from user modification
6. **Test with actual user JWTs** not just as postgres role
7. **Audit related tables** whenever you add RLS to a table
8. **Review functions** that might bypass RLS
9. **Normalize error messages** to prevent information leakage
10. **Use short-lived JWTs** and real-time permission checks
