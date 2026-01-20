# Supabase Auth Helper Functions

This reference documents all Supabase authentication functions available for use in RLS policies.

---

## Core Authentication Functions

### auth.uid()

**Returns**: `UUID` - The current user's unique identifier

**Usage**: This is the most commonly used function in RLS policies. Returns the `id` from `auth.users` table.

```sql
-- Basic usage: Check if user owns the row
USING (auth.uid() = user_id)

-- With NULL handling for anonymous users
USING (auth.uid() IS NOT NULL AND auth.uid() = user_id)
```

**Returns NULL when**:
- User is not authenticated (anon role)
- Invalid or expired JWT
- No JWT present

**Example Policy**:
```sql
CREATE POLICY "Users can view own data"
ON user_profiles
FOR SELECT
TO authenticated
USING (auth.uid() = id);
```

---

### auth.jwt()

**Returns**: `JSONB` - The complete decoded JWT token

**Usage**: Access any claim from the JWT including custom claims.

**JWT Structure**:
```json
{
  "aud": "authenticated",
  "exp": 1234567890,
  "sub": "user-uuid-here",
  "email": "user@example.com",
  "phone": "",
  "app_metadata": {
    "provider": "email",
    "providers": ["email"]
  },
  "user_metadata": {
    "name": "John Doe",
    "avatar_url": "https://..."
  },
  "role": "authenticated",
  "aal": "aal1",
  "amr": [{"method": "password", "timestamp": 1234567890}],
  "session_id": "session-uuid"
}
```

**Accessing Claims**:
```sql
-- Get email
auth.jwt() ->> 'email'

-- Get user metadata (custom fields set during signup)
auth.jwt() -> 'user_metadata' ->> 'organization_id'

-- Get app metadata (set by backend/admin)
auth.jwt() -> 'app_metadata' ->> 'role'

-- Get authentication level
auth.jwt() ->> 'aal'  -- 'aal1' or 'aal2'
```

**Example Policies**:
```sql
-- Check custom role in app_metadata
CREATE POLICY "Admin access"
ON admin_settings
FOR ALL
TO authenticated
USING (
  (auth.jwt() -> 'app_metadata' ->> 'role') = 'admin'
);

-- Multi-tenant isolation via JWT claim
CREATE POLICY "Tenant isolation"
ON tenant_data
FOR ALL
TO authenticated
USING (
  tenant_id = (auth.jwt() -> 'app_metadata' ->> 'tenant_id')::UUID
);

-- Require MFA (aal2)
CREATE POLICY "Require MFA for sensitive data"
ON sensitive_records
FOR SELECT
TO authenticated
USING (
  auth.jwt() ->> 'aal' = 'aal2'
);
```

---

### auth.role()

**Returns**: `TEXT` - The current database role

**Possible Values**:
- `'anon'` - Unauthenticated requests
- `'authenticated'` - Logged in users
- `'service_role'` - Server-side requests with service key
- `'postgres'` - Direct database connection

**Usage**:
```sql
-- Rarely needed since you can use TO clause
CREATE POLICY "..."
TO authenticated  -- Better than checking auth.role()

-- But can be useful in functions
CREATE FUNCTION my_function() AS $$
BEGIN
  IF auth.role() = 'service_role' THEN
    -- Backend-only logic
  END IF;
END;
$$;
```

---

### auth.email()

**Returns**: `TEXT` - The current user's email address

**Usage**:
```sql
-- Check email domain
CREATE POLICY "Company employees only"
ON internal_docs
FOR SELECT
TO authenticated
USING (
  auth.email() LIKE '%@company.com'
);

-- Note: Same as auth.jwt() ->> 'email'
```

---

## JWT Claim Access Patterns

### Standard Claims

| Claim | Access Pattern | Type | Description |
|-------|---------------|------|-------------|
| sub | `auth.uid()` or `auth.jwt() ->> 'sub'` | UUID | User ID |
| email | `auth.email()` or `auth.jwt() ->> 'email'` | TEXT | Email address |
| phone | `auth.jwt() ->> 'phone'` | TEXT | Phone number |
| role | `auth.jwt() ->> 'role'` | TEXT | Database role |
| aud | `auth.jwt() ->> 'aud'` | TEXT | Audience |
| exp | `auth.jwt() ->> 'exp'` | INTEGER | Expiration timestamp |
| iat | `auth.jwt() ->> 'iat'` | INTEGER | Issued at timestamp |
| aal | `auth.jwt() ->> 'aal'` | TEXT | Auth assurance level |

### User Metadata (user-editable)

```sql
-- Set during signup or profile update
auth.jwt() -> 'user_metadata' ->> 'field_name'

-- Examples
auth.jwt() -> 'user_metadata' ->> 'full_name'
auth.jwt() -> 'user_metadata' ->> 'avatar_url'
auth.jwt() -> 'user_metadata' ->> 'preferences'
```

**Setting User Metadata (Client Side)**:
```javascript
// During signup
supabase.auth.signUp({
  email: 'user@example.com',
  password: 'password',
  options: {
    data: {
      full_name: 'John Doe',
      organization: 'Acme Inc'
    }
  }
})

// Update existing user
supabase.auth.updateUser({
  data: { full_name: 'Jane Doe' }
})
```

### App Metadata (admin-only)

```sql
-- Only settable via backend/admin
auth.jwt() -> 'app_metadata' ->> 'field_name'

-- Examples
auth.jwt() -> 'app_metadata' ->> 'role'
auth.jwt() -> 'app_metadata' ->> 'tenant_id'
auth.jwt() -> 'app_metadata' ->> 'permissions'
```

**Setting App Metadata (Server Side)**:
```javascript
// Using admin client
const { data, error } = await supabaseAdmin.auth.admin.updateUserById(
  userId,
  {
    app_metadata: {
      role: 'admin',
      tenant_id: 'tenant-uuid'
    }
  }
)
```

---

## Advanced Patterns

### Checking Array Claims

```sql
-- If permissions is an array in app_metadata
CREATE POLICY "Has permission"
ON protected_table
FOR SELECT
TO authenticated
USING (
  (auth.jwt() -> 'app_metadata' -> 'permissions') ? 'read_all'
  -- The ? operator checks if array contains value
);

-- Alternative with @> (contains)
USING (
  (auth.jwt() -> 'app_metadata' -> 'permissions')::jsonb @> '"read_all"'::jsonb
);
```

### Checking Nested Objects

```sql
-- Deeply nested claim
auth.jwt() -> 'app_metadata' -> 'organization' -> 'settings' ->> 'feature_enabled'

-- Check boolean
USING (
  (auth.jwt() -> 'app_metadata' -> 'features' ->> 'premium')::boolean = true
)
```

### Time-Based Claims

```sql
-- Check if token was recently issued (within last hour)
USING (
  (auth.jwt() ->> 'iat')::integer > extract(epoch from now()) - 3600
);

-- Check token expiration
USING (
  (auth.jwt() ->> 'exp')::integer > extract(epoch from now())
);
```

### Authentication Method Check

```sql
-- Require specific auth method
USING (
  EXISTS (
    SELECT 1
    FROM jsonb_array_elements(auth.jwt() -> 'amr') AS method
    WHERE method ->> 'method' = 'totp'  -- Require TOTP 2FA
  )
);
```

---

## Helper Functions for RLS

### Get Current User's Role from Database

```sql
-- When role is stored in a profiles table, not JWT
CREATE OR REPLACE FUNCTION get_my_role()
RETURNS TEXT
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT role FROM profiles WHERE id = auth.uid();
$$;

-- Usage in policy
USING (get_my_role() = 'admin')
```

### Check Organization Membership

```sql
CREATE OR REPLACE FUNCTION is_org_member(org_id UUID)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1 FROM organization_members
    WHERE organization_id = org_id
    AND user_id = auth.uid()
  );
$$;

-- Usage
USING (is_org_member(organization_id))
```

### Get User's Organizations

```sql
CREATE OR REPLACE FUNCTION my_organizations()
RETURNS SETOF UUID
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT organization_id
  FROM organization_members
  WHERE user_id = auth.uid();
$$;

-- Usage
USING (organization_id IN (SELECT my_organizations()))
```

---

## Database Roles in Supabase

### anon

- Default role for unauthenticated requests
- Should have minimal permissions
- Use in policies: `TO anon`

```sql
-- Allow anonymous read of public data
CREATE POLICY "Public read"
ON public_posts
FOR SELECT
TO anon
USING (is_published = true);
```

### authenticated

- Role for logged-in users
- Has valid JWT
- Use in policies: `TO authenticated`

```sql
CREATE POLICY "Authenticated users"
ON user_data
FOR ALL
TO authenticated
USING (auth.uid() = user_id);
```

### service_role

- Server-side admin access
- **Bypasses RLS by default**
- Never expose service_role key to clients

```sql
-- service_role can do anything, but you can log it
CREATE OR REPLACE FUNCTION log_admin_action()
RETURNS TRIGGER AS $$
BEGIN
  IF auth.role() = 'service_role' THEN
    INSERT INTO admin_audit_log (action, data, performed_at)
    VALUES (TG_OP, row_to_json(NEW), now());
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;
```

---

## Common Mistakes

### 1. Forgetting NULL checks

```sql
-- WRONG: Fails when user is not authenticated
USING (auth.uid() = user_id)

-- BETTER: Explicit for anon users
-- Option A: Use TO authenticated (recommended)
TO authenticated
USING (auth.uid() = user_id)

-- Option B: Explicit NULL check
USING (auth.uid() IS NOT NULL AND auth.uid() = user_id)
```

### 2. Type Casting Errors

```sql
-- WRONG: UUID compared to TEXT
USING (auth.uid() = user_id_text_column)

-- CORRECT: Cast appropriately
USING (auth.uid()::text = user_id_text_column)
-- Or better: Use UUID column type
```

### 3. JWT Claim Type Casting

```sql
-- WRONG: Comparing integer to text
USING ((auth.jwt() ->> 'exp') > 1000)

-- CORRECT: Cast to integer
USING ((auth.jwt() ->> 'exp')::integer > extract(epoch from now()))

-- WRONG: Comparing boolean
USING ((auth.jwt() -> 'app_metadata' ->> 'is_admin') = true)

-- CORRECT: Cast or compare as text
USING ((auth.jwt() -> 'app_metadata' ->> 'is_admin')::boolean = true)
-- Or
USING ((auth.jwt() -> 'app_metadata' ->> 'is_admin') = 'true')
```

### 4. Trusting User Metadata

```sql
-- DANGEROUS: User can set their own role in user_metadata!
USING ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin')

-- SAFE: Use app_metadata (admin-only) for permissions
USING ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin')
```

---

## Quick Reference

```sql
-- Get current user ID
auth.uid()

-- Get current user email
auth.email()
-- or
auth.jwt() ->> 'email'

-- Get custom claim from app_metadata (secure)
auth.jwt() -> 'app_metadata' ->> 'claim_name'

-- Get custom claim from user_metadata (user-editable)
auth.jwt() -> 'user_metadata' ->> 'claim_name'

-- Check if authenticated
auth.uid() IS NOT NULL
-- or use
TO authenticated

-- Get current role
auth.role()

-- Check auth assurance level (MFA)
auth.jwt() ->> 'aal'  -- 'aal1' or 'aal2'

-- Full JWT for debugging
auth.jwt()
```
