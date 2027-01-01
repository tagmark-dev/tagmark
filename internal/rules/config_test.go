package rules

import "testing"

func TestFindConfig(t *testing.T) {
	const (
		key  = "Xn9k3ksu9mI4ROnl89Sm995ytbxAk7jq"
		pass = "rl63XykWZeiNNCiia3an"
	)
	env := func(name, v string) ConfigEntry { return ConfigEntry{Label: name, Named: true, Value: v} }
	arg := func(v string) ConfigEntry { return ConfigEntry{Value: v} }
	for _, c := range []struct {
		name, rule, want string
		e                ConfigEntry
	}{
		{"postgres URL in args", URLPasswordRule, pass, arg("postgres://app:" + pass + "@db.corp.example/app")},
		{"mongodb+srv", URLPasswordRule, pass, env("MONGO_URL", "mongodb+srv://app:"+pass+"@c0.example.net/x?retryWrites=true")},
		{"redis without a user", URLPasswordRule, pass, env("REDIS_URL", "redis://:"+pass+"@cache:6379/0")},
		{"password with an @", URLPasswordRule, "p@ss-W0rd", env("DATABASE_URL", "postgres://app:p@ss-W0rd@db/app")},
		{"base URL userinfo", URLPasswordRule, pass, env("ANTHROPIC_BASE_URL", "https://me:"+pass+"@gw.example.com/v1")},
		{"token as user", URLKeyRule, key, arg("https://" + key + "@git.example.com/a/b")},
		{"query key", URLKeyRule, key, ConfigEntry{Label: "url", Value: "https://mcp.corp.example/mcp?v=1&api_key=" + key}},
		{"query sig", URLKeyRule, key, ConfigEntry{Label: "url", Value: "https://mcp.corp.example/mcp?sig=" + key}},
		{"query key in permission rule", URLKeyRule, key, arg("Bash(curl https://api.example.com/v1?api_key=" + key + ":*)")},
		{"path key", URLKeyRule, key, ConfigEntry{Label: "url", Value: "https://mcp.corp.example/s/" + key + "/mcp"}},
		{"bearer header", ConfigCredentialRule, key, env("Authorization", "Bearer "+key)},
		{"bare header", ConfigCredentialRule, key, env("X-API-Key", key)},
		{"header in args", ConfigCredentialRule, key, arg("Authorization: Bearer " + key)},
		{"header in args, no space", ConfigCredentialRule, key, arg("Authorization:Bearer " + key)},
		{"header in permission rule", ConfigCredentialRule, key, arg("Bash(http api.example.com Authorization:" + key + ":*)")},
		{"assign in permission rule", ConfigCredentialRule, key, arg("Bash(TOKEN=" + key + ":*)")},
		{"quoted password in permission rule", ConfigCredentialRule, "ab cd12ef", arg("Bash(DB_PASSWORD='ab cd12ef' ./run.sh:*)")},
		{"space-separated flag in command", ConfigCredentialRule, key, arg("Bash(tool --api-key " + key + ":*)")},
		{"preceding switch before credential flag", ConfigCredentialRule, key, arg("Bash(tool --verbose --api-key " + key + ":*)")},
		{"standalone URL query key ending in )", URLKeyRule, key + ")", ConfigEntry{Label: "url", Value: "https://mcp.corp.example/?api_key=" + key + ")"}},
		{"remote default password", URLPasswordRule, "deploy", arg("postgres://deploy:deploy@db.company.tld/app")},
		{"remote common password", URLPasswordRule, "password", arg("postgres://app:password@db.corp.internal/prod")},
		{"remote IPv6 common password", URLPasswordRule, "password", arg("postgres://app:password@[2606:4700:4700::1111]/prod")},
		{"flag with =", ConfigCredentialRule, key, arg("--api-key=" + key)},
		{"flag, then value", ConfigCredentialRule, key, ConfigEntry{Prev: "--api-key", Value: key}},
		{"env password", ConfigCredentialRule, "hunter2-x", env("DB_PASSWORD", "hunter2-x")},
		{"env key with a number", ConfigCredentialRule, key, env("API_KEY_2", key)},
		{"console key", ConfigCredentialRule, key, ConfigEntry{Label: "primaryApiKey", Value: key}},
		{"codex bearer", ConfigCredentialRule, key, ConfigEntry{Label: "experimental_bearer_token", Value: key}},
		{"line of a broken file", ConfigCredentialRule, key, arg(`   "CORP_TOKEN": "` + key + `",`)},
	} {
		ms := FindConfig(c.e)
		if len(ms) != 1 {
			t.Errorf("%s: %d matches %+v, want 1", c.name, len(ms), ms)
			continue
		}
		if got := c.e.Value[ms[0].Start:ms[0].End]; got != c.want || ms[0].RuleID != c.rule {
			t.Errorf("%s: %s %q, want %s %q", c.name, ms[0].RuleID, got, c.rule, c.want)
		}
	}

	for _, e := range []ConfigEntry{
		env("API_KEY", "${API_KEY}"),
		env("Authorization", "Bearer ${TOKEN}"),
		env("Authorization", "Bearer $TOKEN_FOR_IT"),
		env("API_KEY", "<your-api-key-here>"),
		env("API_KEY", "your-api-key-goes-here"),
		env("API_KEY", "OPENAI_API_KEY"),
		env("API_KEY", "op://vault/item/field"),
		env("DATABASE_URL", "postgres://app:${DB_PASS}@db/app"),
		env("DATABASE_URL", "postgres://postgres:postgres@localhost:5432/app"),
		env("DATABASE_URL", "postgres://password:password@localhost:5432/app"),
		env("DATABASE_URL", "postgres://postgres:postgres@db:5432/app"),
		env("API_URL", "http://auth:admin@localhost:8080/api"),
		env("API_URL", "http://authorization:password@localhost:8080/api"),
		env("API_URL", "postgres://postgres:postgres@[::1]:5432/app"),
		{Label: "url", Value: "https://api.example.com/callback?authorization=oauth_code&state=1"},
		arg("Bash(psql postgres://postgres:postgres@127.0.0.1:5432:*)"),
		env("DATABASE_URL", "postgres://app@db/app"),
		{Label: "url", Value: "https://docs.google.com/document/d/" + key + "/edit"},
		arg("Bash(curl https://mcp.corp.example/s/" + key + "/mcp:*)"),
		env("PROJECT_ID", "3f2b8c1e-9d47-4a65-b0e2-7c5d1f8a9b34"),
		env("MAX_THINKING_TOKENS", "123456789012"),
		env("SSH_KEY_FILE", "/home/me/.ssh/id_ed25519"),
		env("SIGNING_KEY", "/etc/keys/signing.pem"),
		env("PWD", "/home/me/project"),
		env("SUPABASE_PUBLIC_KEY", key),
		env("SENTRY_DSN", "https://0123456789abcdef0123456789abcdef@o1.ingest.sentry.io/12"),
		{Label: "env_key", Value: "OPENROUTER_API_KEY"},
		{Label: "bearer_token_env_var", Value: "CORP_TOKEN_VARIABLE"},
		{Label: "apiKeyHelper", Value: "/usr/local/bin/get-key.sh"},
		{Label: "url", Value: "https://mcp.example.com/v1/projects/3f2b8c1e-9d47-4a65-b0e2-7c5d1f8a9b34/mcp"},
		{Label: "url", Value: "https://gateway.example.com/v1/0123456789abcdef0123456789abcdef/anthropic"},
		{Label: "command", Value: "npx"},
		{Value: "@modelcontextprotocol/server-postgres@1.2.3"},
		{Value: "--token-limit=100000000000"},
		{Prev: "-y", Value: "@modelcontextprotocol/server-github"},
		{Prev: "--api-key-env", Value: "CORP_API_KEY_VARIABLE"},
	} {
		if ms := FindConfig(e); len(ms) != 0 {
			t.Errorf("harmless %+v reported as %+v", e, ms)
		}
	}
}

// Known failures from review: flags and script names read as credentials, and
// a header with its own scheme word not read at all.
func TestFindConfigFlagsAndScripts(t *testing.T) {
	const key = "8f3cQz71LmVt02xR"
	for _, e := range []ConfigEntry{
		{Prev: "--no-auth", Value: "--transport=streamable"},
		{Prev: "--dangerously-omit-auth", Value: "@scope/long-package"},
		{Prev: "--dangerously-omit-auth", Value: "long-package-name"},
		{Prev: "--api-key", Value: "@scope/long-package@1.2.3"},
		{Prev: "--auth", Value: "oauth-client-credentials"},
		{Value: "Bash(npm run auth:integration-tests)"},
		{Value: "Bash(npm run test-token:integration-e2e-tests:*)"},
		{Value: "Authorization: header required"},
	} {
		if ms := FindConfig(e); len(ms) != 0 {
			t.Errorf("%+v reported as %+v", e, ms)
		}
	}
	for _, e := range []ConfigEntry{
		{Value: "Authorization: ApiKey " + key},
		{Value: "Authorization: Bearer " + key},
		{Value: "Authorization:Bearer " + key},
		{Value: "X-Api-Key:" + key},
		{Value: "X-Api-Key: " + key},
		{Prev: "--api-key", Value: key},
		{Prev: "--auth", Value: key},
	} {
		ms := FindConfig(e)
		if len(ms) != 1 || e.Value[ms[0].Start:ms[0].End] != key {
			t.Errorf("%+v gives %+v", e, ms)
		}
	}
}
