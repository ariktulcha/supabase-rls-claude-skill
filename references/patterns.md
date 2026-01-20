# Common RLS Patterns

This reference contains battle-tested RLS patterns for common access control scenarios.

---

## Pattern 1: User Owns Row

**Use Case**: Users can only access their own data (profiles, settings, personal documents).

**Requirements**:
- Table has a `user_id` column referencing `auth.users.id`
- Each row belongs to exactly one user

**Implementation**:

```sql
-- Enable RLS
ALTER TABLE user_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_documents FORCE ROW LEVEL SECURITY;

-- SELECT: Users see only their own rows
CREATE POLICY "Users can view own documents"
ON user_documents
FOR SELECT
TO authenticated
USING (auth.uid() = user_id);

-- INSERT: Users can only create rows for themselves
CREATE POLICY "Users can create own documents"
ON user_documents
FOR INSERT
TO authenticated
WITH CHECK (auth.uid() = user_id);

-- UPDATE: Users can only update their own rows
CREATE POLICY "Users can update own documents"
ON user_documents
FOR UPDATE
TO authenticated
USING (auth.uid() = user_id)
WITH CHECK (auth.uid() = user_id);

-- DELETE: Users can only delete their own rows
CREATE POLICY "Users can delete own documents"
ON user_documents
FOR DELETE
TO authenticated
USING (auth.uid() = user_id);
```

**Key Points**:
- UPDATE requires both USING (which rows can be updated) and WITH CHECK (what values are valid)
- This prevents users from changing `user_id` to hijack someone else's row

---

## Pattern 2: Team/Organization Access

**Use Case**: Users can access data belonging to their team or organization.

**Requirements**:
- A `team_members` or `organization_members` junction table
- Main table has `team_id` or `organization_id` column

**Schema Example**:
```sql
-- Teams table
CREATE TABLE teams (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  created_at TIMESTAMPTZ DEFAULT now()
);

-- Team membership
CREATE TABLE team_members (
  team_id UUID REFERENCES teams(id) ON DELETE CASCADE,
  user_id UUID REFERENCES auth.users(id) ON DELETE CASCADE,
  role TEXT DEFAULT 'member', -- 'owner', 'admin', 'member'
  PRIMARY KEY (team_id, user_id)
);

-- Team documents
CREATE TABLE team_documents (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  team_id UUID REFERENCES teams(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  content TEXT,
  created_by UUID REFERENCES auth.users(id),
  created_at TIMESTAMPTZ DEFAULT now()
);
```

**Implementation**:

```sql
ALTER TABLE team_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE team_documents FORCE ROW LEVEL SECURITY;

-- Helper function for cleaner policies
CREATE OR REPLACE FUNCTION is_team_member(team_id UUID)
RETURNS BOOLEAN AS $$
  SELECT EXISTS (
    SELECT 1 FROM team_members
    WHERE team_members.team_id = $1
    AND team_members.user_id = auth.uid()
  );
$$ LANGUAGE sql SECURITY DEFINER STABLE;

-- SELECT: Team members can view team documents
CREATE POLICY "Team members can view documents"
ON team_documents
FOR SELECT
TO authenticated
USING (is_team_member(team_id));

-- INSERT: Team members can create documents for their team
CREATE POLICY "Team members can create documents"
ON team_documents
FOR INSERT
TO authenticated
WITH CHECK (
  is_team_member(team_id)
  AND auth.uid() = created_by
);

-- UPDATE: Only document creator can update
CREATE POLICY "Document creator can update"
ON team_documents
FOR UPDATE
TO authenticated
USING (auth.uid() = created_by)
WITH CHECK (auth.uid() = created_by AND is_team_member(team_id));

-- DELETE: Only team admins/owners can delete
CREATE POLICY "Team admins can delete documents"
ON team_documents
FOR DELETE
TO authenticated
USING (
  EXISTS (
    SELECT 1 FROM team_members
    WHERE team_members.team_id = team_documents.team_id
    AND team_members.user_id = auth.uid()
    AND team_members.role IN ('admin', 'owner')
  )
);
```

**Key Points**:
- Using a helper function keeps policies readable
- `SECURITY DEFINER` on the function runs it with elevated privileges (be careful!)
- Consider caching team membership for performance

---

## Pattern 3: Role-Based Access Control (RBAC)

**Use Case**: Different user roles have different access levels.

**Requirements**:
- Users have roles stored in a profiles table or JWT claims
- Clear role hierarchy (e.g., admin > manager > user)

**Schema Example**:
```sql
CREATE TABLE profiles (
  id UUID PRIMARY KEY REFERENCES auth.users(id),
  email TEXT,
  role TEXT DEFAULT 'user' CHECK (role IN ('user', 'manager', 'admin')),
  created_at TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE reports (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  title TEXT NOT NULL,
  content TEXT,
  visibility TEXT DEFAULT 'internal', -- 'public', 'internal', 'confidential'
  department TEXT,
  created_by UUID REFERENCES auth.users(id)
);
```

**Implementation**:

```sql
ALTER TABLE reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE reports FORCE ROW LEVEL SECURITY;

-- Helper: Get current user's role
CREATE OR REPLACE FUNCTION get_user_role()
RETURNS TEXT AS $$
  SELECT role FROM profiles WHERE id = auth.uid();
$$ LANGUAGE sql SECURITY DEFINER STABLE;

-- SELECT: Role-based visibility
CREATE POLICY "Users see public reports"
ON reports
FOR SELECT
TO authenticated
USING (
  visibility = 'public'
  OR (visibility = 'internal' AND get_user_role() IN ('user', 'manager', 'admin'))
  OR (visibility = 'confidential' AND get_user_role() IN ('manager', 'admin'))
);

-- INSERT: Managers and admins can create reports
CREATE POLICY "Managers can create reports"
ON reports
FOR INSERT
TO authenticated
WITH CHECK (
  get_user_role() IN ('manager', 'admin')
  AND auth.uid() = created_by
);

-- UPDATE: Only admins can update any report, managers can update their own
CREATE POLICY "Update based on role"
ON reports
FOR UPDATE
TO authenticated
USING (
  get_user_role() = 'admin'
  OR (get_user_role() = 'manager' AND auth.uid() = created_by)
)
WITH CHECK (
  get_user_role() = 'admin'
  OR (get_user_role() = 'manager' AND auth.uid() = created_by)
);

-- DELETE: Admin only
CREATE POLICY "Admins can delete reports"
ON reports
FOR DELETE
TO authenticated
USING (get_user_role() = 'admin');
```

**Alternative: Using JWT Claims**:
```sql
-- If role is stored in JWT custom claims
CREATE POLICY "Admin access via JWT"
ON reports
FOR ALL
TO authenticated
USING (
  (auth.jwt() -> 'user_metadata' ->> 'role') = 'admin'
);
```

---

## Pattern 4: Multi-Tenant

**Use Case**: SaaS application where each tenant's data is completely isolated.

**Requirements**:
- Every table has `tenant_id` or `organization_id`
- Tenant ID is stored in JWT claims or separate lookup

**Implementation**:

```sql
-- Option A: Tenant ID in JWT claims (recommended)
CREATE OR REPLACE FUNCTION get_tenant_id()
RETURNS UUID AS $$
  SELECT (auth.jwt() -> 'app_metadata' ->> 'tenant_id')::UUID;
$$ LANGUAGE sql STABLE;

-- All policies use this pattern
CREATE POLICY "Tenant isolation"
ON customers
FOR ALL
TO authenticated
USING (tenant_id = get_tenant_id())
WITH CHECK (tenant_id = get_tenant_id());

-- Option B: Lookup tenant from user profile
CREATE OR REPLACE FUNCTION get_tenant_id()
RETURNS UUID AS $$
  SELECT tenant_id FROM profiles WHERE id = auth.uid();
$$ LANGUAGE sql SECURITY DEFINER STABLE;
```

**Complete Example**:
```sql
ALTER TABLE customers ENABLE ROW LEVEL SECURITY;
ALTER TABLE customers FORCE ROW LEVEL SECURITY;

ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE orders FORCE ROW LEVEL SECURITY;

ALTER TABLE products ENABLE ROW LEVEL SECURITY;
ALTER TABLE products FORCE ROW LEVEL SECURITY;

-- Apply to all tenant tables
CREATE POLICY "Tenant isolation - customers"
ON customers FOR ALL TO authenticated
USING (tenant_id = get_tenant_id())
WITH CHECK (tenant_id = get_tenant_id());

CREATE POLICY "Tenant isolation - orders"
ON orders FOR ALL TO authenticated
USING (tenant_id = get_tenant_id())
WITH CHECK (tenant_id = get_tenant_id());

CREATE POLICY "Tenant isolation - products"
ON products FOR ALL TO authenticated
USING (tenant_id = get_tenant_id())
WITH CHECK (tenant_id = get_tenant_id());
```

**Key Points**:
- Use `FOR ALL` here since ALL operations need the same tenant check
- Additional policies can layer on top for role-based access within tenant
- Consider index on `tenant_id` for performance

---

## Pattern 5: Public + Private Content

**Use Case**: Some content is public (blog posts, products), some is private (drafts, user data).

**Requirements**:
- Table has `is_public` or `status` column
- Anonymous users should see public content

**Implementation**:

```sql
ALTER TABLE posts ENABLE ROW LEVEL SECURITY;
ALTER TABLE posts FORCE ROW LEVEL SECURITY;

-- SELECT for anonymous: Public posts only
CREATE POLICY "Anyone can view public posts"
ON posts
FOR SELECT
TO anon
USING (is_public = true AND status = 'published');

-- SELECT for authenticated: Public posts + own posts
CREATE POLICY "Users can view public or own posts"
ON posts
FOR SELECT
TO authenticated
USING (
  (is_public = true AND status = 'published')
  OR auth.uid() = author_id
);

-- INSERT: Authenticated users create their own posts
CREATE POLICY "Users can create posts"
ON posts
FOR INSERT
TO authenticated
WITH CHECK (auth.uid() = author_id);

-- UPDATE: Users update own posts, can't change author
CREATE POLICY "Users can update own posts"
ON posts
FOR UPDATE
TO authenticated
USING (auth.uid() = author_id)
WITH CHECK (auth.uid() = author_id);

-- DELETE: Users delete own posts
CREATE POLICY "Users can delete own posts"
ON posts
FOR DELETE
TO authenticated
USING (auth.uid() = author_id);
```

---

## Pattern 6: Hierarchical Access

**Use Case**: Managers can see their direct reports' data, directors see their managers' data, etc.

**Requirements**:
- Users table with `manager_id` or organizational hierarchy
- Need recursive query or materialized paths

**Implementation (Direct Reports)**:

```sql
-- Schema
CREATE TABLE employees (
  id UUID PRIMARY KEY REFERENCES auth.users(id),
  name TEXT,
  manager_id UUID REFERENCES employees(id),
  department TEXT
);

CREATE TABLE performance_reviews (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  employee_id UUID REFERENCES employees(id),
  review_date DATE,
  rating INTEGER,
  notes TEXT
);

-- Helper: Check if user manages the employee (direct or indirect)
CREATE OR REPLACE FUNCTION manages_employee(employee UUID)
RETURNS BOOLEAN AS $$
  WITH RECURSIVE reports AS (
    -- Direct reports
    SELECT id FROM employees WHERE manager_id = auth.uid()
    UNION
    -- Indirect reports
    SELECT e.id FROM employees e
    INNER JOIN reports r ON e.manager_id = r.id
  )
  SELECT EXISTS (SELECT 1 FROM reports WHERE id = employee);
$$ LANGUAGE sql SECURITY DEFINER STABLE;

-- Policies
ALTER TABLE performance_reviews ENABLE ROW LEVEL SECURITY;

CREATE POLICY "View own or reports reviews"
ON performance_reviews
FOR SELECT
TO authenticated
USING (
  employee_id = auth.uid()
  OR manages_employee(employee_id)
);
```

**Warning**: Recursive queries can be expensive. Consider:
- Materialized paths (`/ceo/vp/director/manager/employee`)
- Closure tables
- Caching hierarchy

---

## Pattern 7: Invite/Share Based Access

**Use Case**: Documents shared via invite links or explicit sharing (like Google Docs).

**Requirements**:
- Shares or invitations table
- Permission levels (view, edit, admin)

**Schema**:
```sql
CREATE TABLE documents (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id UUID REFERENCES auth.users(id),
  title TEXT,
  content TEXT,
  is_public BOOLEAN DEFAULT false
);

CREATE TABLE document_shares (
  document_id UUID REFERENCES documents(id) ON DELETE CASCADE,
  user_id UUID REFERENCES auth.users(id) ON DELETE CASCADE,
  permission TEXT CHECK (permission IN ('view', 'edit', 'admin')),
  PRIMARY KEY (document_id, user_id)
);

-- Optional: Link-based sharing
CREATE TABLE document_links (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  document_id UUID REFERENCES documents(id) ON DELETE CASCADE,
  token TEXT UNIQUE NOT NULL,
  permission TEXT CHECK (permission IN ('view', 'edit')),
  expires_at TIMESTAMPTZ,
  created_by UUID REFERENCES auth.users(id)
);
```

**Implementation**:

```sql
ALTER TABLE documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE documents FORCE ROW LEVEL SECURITY;

-- Helper: Get user's permission level for a document
CREATE OR REPLACE FUNCTION get_document_permission(doc_id UUID)
RETURNS TEXT AS $$
  SELECT
    CASE
      WHEN d.owner_id = auth.uid() THEN 'owner'
      WHEN d.is_public THEN 'view'
      ELSE COALESCE(
        (SELECT permission FROM document_shares
         WHERE document_id = doc_id AND user_id = auth.uid()),
        'none'
      )
    END
  FROM documents d
  WHERE d.id = doc_id;
$$ LANGUAGE sql SECURITY DEFINER STABLE;

-- SELECT: Owner, shared users, or public
CREATE POLICY "View documents with access"
ON documents
FOR SELECT
TO authenticated
USING (
  owner_id = auth.uid()
  OR is_public = true
  OR EXISTS (
    SELECT 1 FROM document_shares
    WHERE document_id = id AND user_id = auth.uid()
  )
);

-- UPDATE: Owner or users with edit/admin permission
CREATE POLICY "Edit documents with permission"
ON documents
FOR UPDATE
TO authenticated
USING (
  owner_id = auth.uid()
  OR EXISTS (
    SELECT 1 FROM document_shares
    WHERE document_id = id
    AND user_id = auth.uid()
    AND permission IN ('edit', 'admin')
  )
)
WITH CHECK (
  -- Can't change owner
  owner_id = (SELECT owner_id FROM documents WHERE id = documents.id)
);

-- DELETE: Owner only
CREATE POLICY "Owner can delete document"
ON documents
FOR DELETE
TO authenticated
USING (owner_id = auth.uid());

-- Shares table policies
ALTER TABLE document_shares ENABLE ROW LEVEL SECURITY;

-- Only document owner or admins can manage shares
CREATE POLICY "Owner manages shares"
ON document_shares
FOR ALL
TO authenticated
USING (
  EXISTS (
    SELECT 1 FROM documents
    WHERE id = document_id AND owner_id = auth.uid()
  )
  OR EXISTS (
    SELECT 1 FROM document_shares ds
    WHERE ds.document_id = document_shares.document_id
    AND ds.user_id = auth.uid()
    AND ds.permission = 'admin'
  )
)
WITH CHECK (
  EXISTS (
    SELECT 1 FROM documents
    WHERE id = document_id AND owner_id = auth.uid()
  )
);
```

---

## Pattern 8: Time-Based Access

**Use Case**: Access restricted to certain times (business hours, before deadline).

**Implementation**:

```sql
-- Example: Submissions only allowed before deadline
CREATE POLICY "Submit before deadline"
ON submissions
FOR INSERT
TO authenticated
WITH CHECK (
  auth.uid() = user_id
  AND EXISTS (
    SELECT 1 FROM assignments
    WHERE id = assignment_id
    AND deadline > now()
  )
);

-- Example: Business hours only (9 AM - 6 PM UTC)
CREATE POLICY "Business hours access"
ON sensitive_data
FOR SELECT
TO authenticated
USING (
  EXTRACT(HOUR FROM now()) BETWEEN 9 AND 17
  AND EXTRACT(DOW FROM now()) BETWEEN 1 AND 5  -- Monday-Friday
);
```

---

## Pattern 9: Soft Delete Filtering

**Use Case**: Rows marked as deleted should be hidden from normal queries.

**Implementation**:

```sql
-- Schema
CREATE TABLE items (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT,
  owner_id UUID REFERENCES auth.users(id),
  deleted_at TIMESTAMPTZ DEFAULT NULL  -- NULL = not deleted
);

-- Base policy: Only show non-deleted items
CREATE POLICY "Hide deleted items"
ON items
FOR SELECT
TO authenticated
USING (
  deleted_at IS NULL
  AND owner_id = auth.uid()
);

-- "Delete" actually sets deleted_at
CREATE POLICY "Soft delete own items"
ON items
FOR UPDATE
TO authenticated
USING (owner_id = auth.uid() AND deleted_at IS NULL)
WITH CHECK (owner_id = auth.uid());

-- Prevent actual deletion
CREATE POLICY "No hard delete"
ON items
FOR DELETE
TO authenticated
USING (false);  -- Nobody can hard delete

-- Admin can see and restore deleted items
CREATE POLICY "Admin sees all"
ON items
FOR SELECT
TO authenticated
USING (
  EXISTS (
    SELECT 1 FROM profiles
    WHERE id = auth.uid() AND role = 'admin'
  )
);
```

---

## Pattern 10: Admin Bypass

**Use Case**: Admins need full access regardless of other policies.

**Implementation**:

```sql
-- Option A: Single admin policy (recommended)
-- Add to each table AFTER other policies

CREATE POLICY "Admin full access"
ON {table_name}
FOR ALL
TO authenticated
USING (
  EXISTS (
    SELECT 1 FROM profiles
    WHERE id = auth.uid()
    AND role = 'admin'
  )
);

-- Option B: Using custom JWT claim
CREATE POLICY "Admin full access via JWT"
ON {table_name}
FOR ALL
TO authenticated
USING (
  (auth.jwt() -> 'user_metadata' ->> 'is_admin')::boolean = true
);

-- Option C: Database role (advanced)
-- Requires creating a separate Postgres role
CREATE POLICY "Admin role access"
ON {table_name}
FOR ALL
TO admin_role
USING (true);
```

**Key Points**:
- Admin policies are PERMISSIVE by default, so they OR with other policies
- Only ONE admin policy needed per table (using `FOR ALL`)
- Consider audit logging for admin actions
