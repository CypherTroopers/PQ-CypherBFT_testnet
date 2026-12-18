// Copyright 2016 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package params

import (
	"fmt"

	gethversion "github.com/ethereum/go-ethereum/version"
)

const (
	// Report the Geth release linked into this build. Cypherium has its
	// own release number and its own protocol and fork schedule.
	VersionMajor = gethversion.Major
	VersionMinor = gethversion.Minor
	VersionPatch = gethversion.Patch
	VersionMeta  = gethversion.Meta

	CypherVersionMajor = 2
	CypherVersionMinor = 0
	CypherVersionPatch = 0
)

// Version holds the textual version string.
var Version = func() string {
	return fmt.Sprintf("%d.%d.%d", VersionMajor, VersionMinor, VersionPatch)
}()

// VersionWithMeta holds the textual version string including the metadata.
var VersionWithMeta = func() string {
	v := Version
	if VersionMeta != "" {
		v += "-" + VersionMeta
	}
	return v
}()

// CypherVersion identifies the Cypherium release independently of Geth.
var CypherVersion = func() string {
	return fmt.Sprintf("%d.%d.%d", CypherVersionMajor, CypherVersionMinor, CypherVersionPatch)
}()

// ArchiveVersion combines the Geth release and the Cypherium commit.
func ArchiveVersion(gitCommit string) string {
	vsn := Version
	if VersionMeta != "stable" {
		vsn += "-" + VersionMeta
	}
	if len(gitCommit) >= 8 {
		vsn += "-" + gitCommit[:8]
	}
	return vsn
}

func VersionWithCommit(gitCommit, gitDate string) string {
	vsn := VersionWithMeta
	if len(gitCommit) >= 8 {
		vsn += "-" + gitCommit[:8]
	}
	if (VersionMeta != "stable") && (gitDate != "") {
		vsn += "-" + gitDate
	}

	vsn += "(cypherium-v" + CypherVersion + ")"

	return vsn
}
