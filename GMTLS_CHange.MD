# Vault 国密 (GM/SM2) 改造变更记录

本项目已将 HashiCorp Vault 的核心加密通信层从标准 TLS (ECDSA/RSA) 全面替换为国密算法 (SM2/SM3/SM4)。以下是详细的变更记录。

## 1. 核心 TLS 与 密钥管理
**涉及文件**: `vault/core.go`, `vault/cluster.go`

*   **库替换**: 将原生 `crypto/tls` 替换为 `github.com/tjfoc/gmsm/gmtls`。
*   **私钥类型**: 核心集群私钥从 `*ecdsa.PrivateKey` (P-521) 替换为 `*sm2.PrivateKey`。
*   **证书生成**: `setupCluster` 函数现在使用 `github.com/tjfoc/gmsm/x509` 生成自签名的 SM2 证书，而非原生的 X.509 证书。
*   **原子存储**: 内部的 `atomic.Value` (如 `localClusterPrivateKey`, `localClusterParsedCert`) 现在存储相应的 GM 结构体。

## 2. 请求转发层 (Request Forwarding)
**涉及文件**: `vault/request_forwarding.go`

*   **接口适配**: 
    *   `ClientLookup`: 返回 `*gmtls.Certificate`。
    *   `ServerLookup`: 返回 `*gmtls.Certificate`。
    *   `ServerName`: 解析 `*gmx509.Certificate`。
    *   `CALookup`: 返回 `[]*gmx509.Certificate`。
*   **握手信息**: 使用 `gmtls.ClientHelloInfo` 和 `gmtls.CertificateRequestInfo` 替代标准 TLS 对应结构。
*   **连接层**: `Handoff` 接收 `*gmtls.Conn` 而非 `*tls.Conn`。

## 3. 测试基础设施
**涉及文件**: `vault/testing.go`, `vault/cluster_test.go`

*   **集群初始化**: `NewTestCluster` 现在生成 SM2 CA 根证书和节点证书。
*   **测试核心结构**: `TestClusterCore` 结构体中的 `ServerKey` 字段类型更新为 `*sm2.PrivateKey`，`tlsConfig` 更新为 `*gmtls.Config`。
*   **监听器**: 测试服务器使用 `gmtls.NewListener` 启动。
*   **协议验证**: `TestCluster_ListenForRequests` 测试用例现在验证连接版本是否为 `gmtls.VersionGMSSL`，不再兼容 TLS 1.2/1.3。
*   **兼容性调整**: 移除了对 `reloadutil` 的部分依赖（如 `CertificateGetter`），因为它强依赖于标准 TLS。
*   **客户端构建**: `getAPIClient` 方法中自定义了 `http.Transport` 的 `DialTLSContext`，使用 `gmtls.Client` 进行拨号。

## 4. 客户端 SDK
**涉及文件**: `api/client.go`

*   **传输层改造**: `DefaultConfig` 和 `configureTLS` 已被重写。由于 Go 的 `http.Transport` 不直接支持 `gmtls.Config`，我们清空了 `TLSClientConfig` 并实现了自定义的 `DialTLSContext` 闭包，在其中调用 `gmtls.Dial`。

## 5. Wrapping Keys (兼容性保留)
**涉及文件**: `vault/wrapping.go`

*   **Cubbyhole Wrapping**: 此处 **保留** 了标准 ECDSA P-521 算法。
*   **原因**: Cubbyhole wrapping token 使用 JWE/JWT 格式，依赖 `github.com/go-jose/go-jose/v3` 库。该库目前不支持 SM2 算法。为了保证功能可用性，wrapping key (用于封装响应的临时密钥) 保持原样，与集群通信层的 SM2 密钥分离。
*   **标识**: 明确指定密钥类型为 `"ecdsa-p521"`，避免与现在的默认核心密钥类型 `"sm2"` 混淆。

## 总结
构建现在应该基于 `tjfoc/gmsm` 套件运行。所有节点间的通信（集群对等通信、请求转发）以及客户端到服务器的通信均强制使用国密 SSL 协议。
