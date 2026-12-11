package auth

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	codexauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// devyre: the earlier files of an account a sign-in saves. A provider names an account's file for
// more than the account (Claude a seat's organization, which an earlier sign-in may not have known;
// ChatGPT the plan, which changes), so a sign-in may save the account under a new name while a file
// of it under an earlier one stays: a second credential of the one account, whose sign-in the new
// one ended. Both saves of a sign-in (the management routes' saveTokenRecord and Manager.Login)
// take those files over through this one step: TakeEarlierFiles before the save, RemoveEarlierFiles
// after it. Before, only Claude's legacy name was taken over, and each save had its own copy.

// earlierFilesFinders find, by provider, the stored credentials that are the account a sign-in's
// record is, under another name. A provider whose file name can change between sign-ins of one
// account adds its finder here, and both saves take it.
var earlierFilesFinders = map[string]func(context.Context, coreauth.Store, *coreauth.Auth) ([]*coreauth.Auth, error){
	"claude": func(ctx context.Context, store coreauth.Store, record *coreauth.Auth) ([]*coreauth.Auth, error) {
		legacy, errFind := claudeauth.FindMatchingLegacyCredential(ctx, store, record)
		if errFind != nil || legacy == nil {
			return nil, errFind
		}
		return []*coreauth.Auth{legacy}, nil
	},
	"codex": codexauth.FindEarlierCredentials,
}

// TakeEarlierFiles finds the stored credentials that are the account record is, under another
// name, the newest first, and merges each one's metadata into record as a sign-in merges its own
// file's (coreauth.MergeExistingAuthMetadata: the keys record lacks, never a token or the earlier
// sign-in's end, so the newest file's setting wins). The caller saves record, then passes what this
// returned to RemoveEarlierFiles.
func TakeEarlierFiles(ctx context.Context, store coreauth.Store, record *coreauth.Auth) ([]*coreauth.Auth, error) {
	if store == nil || record == nil {
		return nil, nil
	}
	find := earlierFilesFinders[strings.ToLower(strings.TrimSpace(record.Provider))]
	if find == nil {
		return nil, nil
	}
	earlier, errFind := find(ctx, store, record)
	if errFind != nil {
		return nil, errFind
	}
	sort.SliceStable(earlier, func(i, j int) bool { return earlier[i].UpdatedAt.After(earlier[j].UpdatedAt) })
	for _, file := range earlier {
		coreauth.MergeExistingAuthMetadata(record, file.Metadata)
	}
	return earlier, nil
}

// RemoveEarlierFiles removes the files TakeEarlierFiles found, once record was saved at savedPath.
// Nothing saved, nothing is removed. Each is tried; a removal that fails leaves the new file saved
// and the earlier one where it was, and is an error, so the sign-in says it.
func RemoveEarlierFiles(ctx context.Context, store coreauth.Store, record *coreauth.Auth, savedPath string, earlier []*coreauth.Auth) error {
	if len(earlier) == 0 || record == nil {
		return nil
	}
	provider := strings.TrimSpace(record.Provider)
	if strings.TrimSpace(savedPath) == "" {
		return fmt.Errorf("canonical %s credential was not persisted; its earlier files were kept", provider)
	}
	var failed []error
	for _, file := range earlier {
		if file == nil || sameStoredFile(file.Attributes[coreauth.AttributePath], savedPath) {
			continue
		}
		id := strings.TrimSpace(file.ID)
		if id == "" {
			id = strings.TrimSpace(file.FileName)
		}
		if id == "" {
			continue
		}
		if errDelete := store.Delete(ctx, id); errDelete != nil {
			failed = append(failed, errDelete)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("canonical %s credential saved but removing %d of its earlier files failed: %w", provider, len(failed), errors.Join(failed...))
	}
	return nil
}

func sameStoredFile(path, savedPath string) bool {
	path, savedPath = strings.TrimSpace(path), strings.TrimSpace(savedPath)
	if path == "" || savedPath == "" {
		return false
	}
	path, savedPath = filepath.Clean(path), filepath.Clean(savedPath)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(path, savedPath)
	}
	return path == savedPath
}
