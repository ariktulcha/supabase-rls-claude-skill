# Supabase RLS Architect

![Supabase](https://img.shields.io/badge/Supabase-3ECF8E?style=for-the-badge&logo=supabase&logoColor=white)
![Postgres](https://img.shields.io/badge/PostgreSQL-316192?style=for-the-badge&logo=postgresql&logoColor=white)
![Claude Skill](https://img.shields.io/badge/Claude-Skill-blueviolet?style=for-the-badge)
![Security](https://img.shields.io/badge/Security-First-red?style=for-the-badge)

A Claude Code skill for generating secure Row Level Security (RLS) policies for Supabase from natural language descriptions, and auditing existing policies for vulnerabilities.

## Features

- **Policy Generator**: Convert natural language access requirements into secure RLS policies
- **Security Auditor**: Analyze existing policies for vulnerabilities and misconfigurations
- **Pattern Library**: 10+ battle-tested patterns for common access control scenarios
- **Vulnerability Database**: Learn from real-world RLS security issues
- **Hebrew & English Support**: Describe your requirements in either language
- **Migration Generator**: Safely update existing policies with rollback scripts

## Installation

Add this skill to your Claude Code configuration:

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/supabase-rls-architect.git

# Add to your Claude Code skills directory
# (location varies by installation)
```

## Usage Examples

### Generate Policies from Natural Language

**Input:**
```
טבלת posts:
- משתמשים יכולים לראות רק פוסטים פאבליק או פוסטים שלהם
- משתמשים יכולים לערוך ולמחוק רק פוסטים שלהם
- משתמשים מחוברים יכולים ליצור פוסטים
- אדמינים יכולים לעשות הכל
```

**Output:**
```sql
-- Enable RLS
ALTER TABLE posts ENABLE ROW LEVEL SECURITY;
ALTER TABLE posts FORCE ROW LEVEL SECURITY;

-- SELECT: Public posts OR own posts
CREATE POLICY "Users can view public or own posts"
ON posts FOR SELECT
TO authenticated
USING (
  is_public = true
  OR auth.uid() = user_id
);

-- INSERT: Authenticated users only
CREATE POLICY "Authenticated users can create posts"
ON posts FOR INSERT
TO authenticated
WITH CHECK (auth.uid() = user_id);

-- UPDATE: Own posts only
CREATE POLICY "Users can update own posts"
ON posts FOR UPDATE
TO authenticated
USING (auth.uid() = user_id)
WITH CHECK (auth.uid() = user_id);

-- DELETE: Own posts only
CREATE POLICY "Users can delete own posts"
ON posts FOR DELETE
TO authenticated
USING (auth.uid() = user_id);

-- ADMIN: Full access
CREATE POLICY "Admins have full access"
ON posts FOR ALL
TO authenticated
USING (
  EXISTS (
    SELECT 1 FROM profiles
    WHERE id = auth.uid()
    AND role = 'admin'
  )
);
```

### Audit Existing Policies

**Input:**
```
Audit these policies:
[paste your SQL]
```

**Output:**
```markdown
# RLS Security Audit: posts table

## Summary
- **Security Score:** 6/10
- **Critical Issues:** 2
- **Warnings:** 3

## Critical Issues

### 1. Missing WITH CHECK on UPDATE policy
**Risk:** Users can update `user_id` field to hijack others' posts
**Fix:** Add WITH CHECK clause...
```

## Common Patterns Included

| Pattern | Use Case |
|---------|----------|
| User Owns Row | `auth.uid() = user_id` |
| Team/Org Access | Junction table lookup |
| Role-Based (RBAC) | Check role in profiles table |
| Multi-Tenant | Tenant isolation via JWT claims |
| Public + Private | `is_public = true OR auth.uid() = owner_id` |
| Hierarchical | Manager sees reports' data |
| Invite/Share Based | Check shares table |
| Time-Based | Access during certain periods |
| Soft Delete | Filter `deleted_at IS NULL` (show non-deleted) |
| Admin Bypass | Separate admin policy |

## Security Audit Checklist

The skill checks for:

| Check | Severity |
|-------|----------|
| RLS Enabled | Critical |
| RLS Forced | Critical |
| Missing USING clause | Critical |
| Missing WITH CHECK | Critical |
| auth.uid() validation | Critical |
| Role escalation | Critical |
| Unprotected related tables | High |
| SECURITY DEFINER functions | High |
| Permissive vs Restrictive misuse | Medium |
| Anonymous access review | Medium |

## Project Structure

```
supabase-rls-architect/
├── SKILL.md                           # Main skill instructions
├── README.md                          # This file
└── references/
    ├── patterns.md                    # Common RLS patterns with examples
    ├── audit-checklist.md             # Security audit rules
    ├── common-vulnerabilities.md      # Known RLS mistakes & exploits
    └── supabase-auth-functions.md     # auth.uid(), auth.jwt(), etc.
```

## Reference Files

- **[patterns.md](references/patterns.md)** - 10 detailed RLS patterns with full SQL examples
- **[audit-checklist.md](references/audit-checklist.md)** - 16 security checks with detection queries
- **[common-vulnerabilities.md](references/common-vulnerabilities.md)** - 10 real-world vulnerabilities and fixes
- **[supabase-auth-functions.md](references/supabase-auth-functions.md)** - Complete auth function reference

## Contributing

Contributions are welcome! Please feel free to submit issues and pull requests.

### Areas for Contribution

- Additional RLS patterns
- New vulnerability documentation
- Improved audit checks
- Translations

## License

MIT License

## Related Resources

- [Supabase RLS Documentation](https://supabase.com/docs/guides/auth/row-level-security)
- [PostgreSQL Row Security Policies](https://www.postgresql.org/docs/current/ddl-rowsecurity.html)
- [OWASP Access Control Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Access_Control_Cheat_Sheet.html)

---

Built with security in mind. A single RLS mistake can expose all your data - this skill helps you get it right.
