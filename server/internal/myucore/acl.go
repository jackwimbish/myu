package myucore

import (
	"errors"
	"path"
	"strings"
	"time"
)

// NormalizePath cleans and validates a semantic document path (always starts with "/").
func NormalizePath(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("empty path")
	}
	if strings.Contains(s, "\\") || strings.ContainsRune(s, 0) {
		return "", errors.New("invalid characters in path")
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	// Reject raw ".." segments before cleaning so traversal attempts fail explicitly.
	for _, seg := range strings.Split(s, "/") {
		if seg == ".." {
			return "", errors.New("path traversal not allowed")
		}
	}
	cleaned := path.Clean(s)
	if cleaned == "/" || cleaned == "." {
		return "", errors.New("path cannot be root")
	}
	return cleaned, nil
}

// DefaultFolderRules returns the standard safe baseline folder defaults.
func DefaultFolderRules() []FolderDefault {
	return []FolderDefault{
		{Prefix: "/private/", MinTier: TierOwner},
		{Prefix: "/public/", MinTier: TierPublic},
	}
}

// EvaluateACL deterministically checks whether visitor may read docPath at time now.
func EvaluateACL(
	docPath string,
	explicitRule *ACLRule,
	folderDefaults []FolderDefault,
	grants []ScopedGrant,
	visitor Visitor,
	now time.Time,
) bool {
	cleaned, err := NormalizePath(docPath)
	if err != nil {
		return false
	}

	// 1. Owner always allowed.
	if visitor.IsOwner {
		return true
	}

	// 2. Active scoped peer grant covering this path or prefix.
	if visitor.RootKey != "" {
		for _, g := range grants {
			if g.RootKey != visitor.RootKey {
				continue
			}
			if g.ExpiresAt != "" {
				exp, err := time.Parse(time.RFC3339, g.ExpiresAt)
				if err != nil || !now.Before(exp) {
					continue
				}
			}
			if grantMatchesPath(g.Path, cleaned) {
				return true
			}
		}
	}

	// 3. Determine effective ACL rule (explicit per-path rule > longest matching folder default > owner-only).
	effective := resolveEffectiveACL(cleaned, explicitRule, folderDefaults)

	// 4. Explicit rootKey allow-list (e.g., host-owned DM thread participants).
	if visitor.RootKey != "" {
		for _, rk := range effective.AllowRootKeys {
			if rk == visitor.RootKey {
				return true
			}
		}
	}

	// 5. Trust tier ladder check.
	vRank, vOK := TierRank(visitor.Tier)
	mRank, mOK := TierRank(effective.MinTier)
	if vOK && mOK && effective.MinTier != TierOwner && vRank >= mRank {
		return true
	}

	// 6. Orthogonal circles intersection.
	if len(effective.Circles) > 0 && len(visitor.Circles) > 0 {
		circleSet := make(map[string]struct{}, len(visitor.Circles))
		for _, c := range visitor.Circles {
			circleSet[strings.ToLower(strings.TrimSpace(c))] = struct{}{}
		}
		for _, c := range effective.Circles {
			if _, ok := circleSet[strings.ToLower(strings.TrimSpace(c))]; ok {
				return true
			}
		}
	}

	return false
}

func resolveEffectiveACL(cleanedPath string, explicit *ACLRule, defaults []FolderDefault) ACLRule {
	if explicit != nil {
		rule := *explicit
		if rule.MinTier == "" {
			rule.MinTier = TierOwner
		}
		return rule
	}
	bestLen := -1
	var best *FolderDefault
	for i := range defaults {
		pref := defaults[i].Prefix
		if !strings.HasPrefix(pref, "/") {
			pref = "/" + pref
		}
		if !strings.HasSuffix(pref, "/") {
			pref += "/"
		}
		if strings.HasPrefix(cleanedPath, pref) && len(pref) > bestLen {
			bestLen = len(pref)
			best = &defaults[i]
		}
	}
	if best != nil {
		return ACLRule{MinTier: best.MinTier}
	}
	return ACLRule{MinTier: TierOwner}
}

func grantMatchesPath(grantPath, targetPath string) bool {
	gp := strings.TrimSpace(grantPath)
	if gp == "" {
		return false
	}
	if !strings.HasPrefix(gp, "/") {
		gp = "/" + gp
	}
	if strings.HasSuffix(gp, "/") {
		return strings.HasPrefix(targetPath, gp)
	}
	return targetPath == gp
}
