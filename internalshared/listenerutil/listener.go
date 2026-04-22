// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: BUSL-1.1

package listenerutil

import (
	"fmt"
	"io/ioutil"
	"net"
	"os"
	osuser "os/user"
	"strconv"
	"sync"
	// "time"

	"github.com/hashicorp/cli"
	// "github.com/hashicorp/errwrap"
	gmtls "github.com/tjfoc/gmsm/gmtls"
	gmx509 "github.com/tjfoc/gmsm/x509"
	"github.com/hashicorp/vault/internalshared/configutil"
	"github.com/hashicorp/vault/sdk/helper/tlsutil"
)

type Listener struct {
	net.Listener
	Config *configutil.Listener
}

// ... existing UnixSocketsConfig and rmListener ...
type UnixSocketsConfig struct {
	User  string `hcl:"user"`
	Mode  string `hcl:"mode"`
	Group string `hcl:"group"`
}

type rmListener struct {
	net.Listener
	Path string
}

func (l *rmListener) Close() error {
	if err := l.Listener.Close(); err != nil {
		return err
	}
	return os.Remove(l.Path)
}

func UnixSocketListener(path string, unixSocketsConfig *UnixSocketsConfig) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("failed to remove socket file: %v", err)
	}

	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}

	if unixSocketsConfig != nil {
		err = setFilePermissions(path, unixSocketsConfig.User, unixSocketsConfig.Group, unixSocketsConfig.Mode)
		if err != nil {
			return nil, fmt.Errorf("failed to set file system permissions on the socket file: %s", err)
		}
	}

	return &rmListener{
		Listener: ln,
		Path:     path,
	}, nil
}

// simpleCertGetter implements a basic certificate reloader for GM/T
type simpleCertGetter struct {
	certFile string
	keyFile  string
	cert     *gmtls.Certificate
	lock     sync.RWMutex
}

func (c *simpleCertGetter) Reload() error {
	cert, err := gmtls.LoadX509KeyPair(c.certFile, c.keyFile)
	if err != nil {
		return err
	}
	c.lock.Lock()
	defer c.lock.Unlock()
	c.cert = &cert
	return nil
}

func (c *simpleCertGetter) GetCertificate(clientHello *gmtls.ClientHelloInfo) (*gmtls.Certificate, error) {
	c.lock.RLock()
	defer c.lock.RUnlock()
	return c.cert, nil
}

func TLSConfig(
	l *configutil.Listener,
	props map[string]string,
	ui cli.Ui,
) (*gmtls.Config, func() error, error) {
	props["tls"] = "disabled"

	if l.TLSDisable {
		return nil, nil, nil
	}

	// Basic implementation of certificate loading without reloadutil (since it's not GM aware)
	cg := &simpleCertGetter{
		certFile: l.TLSCertFile,
		keyFile:  l.TLSKeyFile,
	}

	if err := cg.Reload(); err != nil {
		return nil, nil, fmt.Errorf("error loading TLS cert: %w", err)
	}

	tlsConf := &gmtls.Config{
		GetCertificate: cg.GetCertificate,
		ClientAuth:     gmtls.RequestClientCert,
		MinVersion:     gmtls.VersionTLS12,
	}

	// Map versions
	if l.TLSMinVersion != "" {
		if v, ok := tlsutil.TLSLookup[l.TLSMinVersion]; ok {
			tlsConf.MinVersion = v
		}
	}
	if l.TLSMaxVersion != "" {
		if v, ok := tlsutil.TLSLookup[l.TLSMaxVersion]; ok {
			tlsConf.MaxVersion = v
		}
	}

	if l.TLSRequireAndVerifyClientCert {
		tlsConf.ClientAuth = gmtls.RequireAndVerifyClientCert
		if l.TLSClientCAFile != "" {
			caPool := gmx509.NewCertPool()
			data, err := ioutil.ReadFile(l.TLSClientCAFile)
			if err != nil {
				return nil, nil, fmt.Errorf("failed to read tls_client_ca_file: %w", err)
			}
			if !caPool.AppendCertsFromPEM(data) {
				return nil, nil, fmt.Errorf("failed to parse CA certificate")
			}
			tlsConf.ClientCAs = caPool
		}
	}

	if l.TLSDisableClientCerts {
		tlsConf.ClientAuth = gmtls.NoClientCert
	}
	
	props["tls"] = "enabled"

	// Define a simple reload function
	reloadFunc := func() error {
		return cg.Reload()
	}

	return tlsConf, reloadFunc, nil
}


// setFilePermissions handles configuring ownership and permissions
// settings on a given file. All permission/ownership settings are
// optional. If no user or group is specified, the current user/group
// will be used. Mode is optional, and has no default (the operation is
// not performed if absent). User may be specified by name or ID, but
// group may only be specified by ID.
func setFilePermissions(path string, user, group, mode string) error {
	var err error
	uid, gid := os.Getuid(), os.Getgid()

	if user != "" {
		if uid, err = strconv.Atoi(user); err == nil {
			goto GROUP
		}

		// Try looking up the user by name
		u, err := osuser.Lookup(user)
		if err != nil {
			return fmt.Errorf("failed to look up user %q: %v", user, err)
		}
		uid, _ = strconv.Atoi(u.Uid)
	}

GROUP:
	if group != "" {
		if gid, err = strconv.Atoi(group); err == nil {
			goto OWN
		}

		// Try looking up the user by name
		g, err := osuser.LookupGroup(group)
		if err != nil {
			return fmt.Errorf("failed to look up group %q: %v", user, err)
		}
		gid, _ = strconv.Atoi(g.Gid)
	}

OWN:
	if err := os.Chown(path, uid, gid); err != nil {
		return fmt.Errorf("failed setting ownership to %d:%d on %q: %v",
			uid, gid, path, err)
	}

	if mode != "" {
		mode, err := strconv.ParseUint(mode, 8, 32)
		if err != nil {
			return fmt.Errorf("invalid mode specified: %v", mode)
		}
		if err := os.Chmod(path, os.FileMode(mode)); err != nil {
			return fmt.Errorf("failed setting permissions to %d on %q: %v",
				mode, path, err)
		}
	}

	return nil
}
