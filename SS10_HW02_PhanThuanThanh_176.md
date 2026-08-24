# Bài 2: Dò Lỗi & Tối Ưu Code Tích Hợp SDK Tracing

---

## 1. Phân Tích Lỗi Bảo Mật & Lỗi Logic Trong Đoạn Code Cũ

### 1.1. Lỗ Hổng Bảo Mật Nghiêm Trọng (Security Vulnerabilities)
*   **Hardcode API Keys (Lộ lọt thông tin cấu hình nhạy cảm):**
    *   **Chi tiết:** Các khóa `public-key` (`pk-lf-1234567890abcdef`) và `secret-key` (`sk-lf-0987654321fedcba`) bị viết trực tiếp vào mã nguồn Java trong lớp `LangfuseConfig`.
    *   **Hậu quả:** Khi mã nguồn được đẩy lên hệ thống quản lý phiên bản (như GitHub, GitLab), các API key này sẽ bị lộ. Kẻ xấu có thể lấy cắp và truy cập trái phép vào trang quản trị Langfuse, đánh cắp dữ liệu trace hoặc thực hiện các cuộc tấn công spam telemetry làm phát sinh chi phí lớn.
*   **Rò rỉ thông tin cá nhân nhạy cảm (PII - Personally Identifiable Information Leakage):**
    *   **Chi tiết:** Trong `TransferService`, thông tin người dùng (`user`), tài khoản thụ hưởng (`toAccount`), và số tiền giao dịch (`amount`) được truyền trực tiếp dưới dạng plain-text lên Langfuse ở cả input và output của trace.
    *   **Hậu quả:** Vi phạm nghiêm trọng luật bảo vệ dữ liệu (như GDPR, PCI-DSS, Nghị định 13/2023/NĐ-CP về bảo vệ dữ liệu cá nhân tại Việt Nam). Thông tin giao dịch tài chính nhạy cảm của khách hàng bị lưu trữ bất hợp pháp ở bên thứ ba dưới dạng không mã hóa/che giấu.

### 1.2. Lỗi Logic & Thiết Kế Hệ Thống (Logic & Design Issues)
*   **Thiếu định danh Session ID và User ID tập trung:**
    *   **Chi tiết:** Đoạn code khởi tạo trace `new Trace().name("bank-transfer")` mà không gán `sessionId` hay `userId` tương ứng với giao dịch.
    *   **Hậu quả:** Mất khả năng truy vết giao dịch tập trung (Distributed Tracing). Trong môi trường microservices, nếu không có Session ID/User ID để liên kết các span/trace lại với nhau, việc debug hoặc tìm kiếm lỗi của một giao dịch cụ thể sẽ trở nên cực kỳ khó khăn.
*   **Cố định cấu hình Host URL (Environment Hardcoding):**
    *   **Chi tiết:** Đường dẫn `https://cloud.langfuse.com` bị viết cứng trong code.
    *   **Hậu quả:** Thiếu linh hoạt khi triển khai ứng dụng qua các môi trường khác nhau (như Dev, Staging, Production) vốn cần các host hoặc project Langfuse riêng biệt. Việc thay đổi host bắt buộc phải sửa mã nguồn và build lại ứng dụng.
*   **Sử dụng `System.out.println` để ghi log:**
    *   **Chi tiết:** Sử dụng lệnh in trực tiếp ra console `System.out.println("Processing transfer...")`.
    *   **Hậu quả:** Đây là một phản mẫu (anti-pattern) trong sản xuất. Nó không hỗ trợ phân chia log level (INFO, DEBUG, ERROR), làm chậm hiệu năng do thao tác I/O đồng bộ, và không thể thu thập tập trung qua các agent ghi log (như Logback, ELK, v.v.).

---

## 2. Tệp Cấu Hình `application.yml` An Toàn

```yaml
rikkeipay:
  langfuse:
    public-key: ${LANGFUSE_PUBLIC_KEY:pk-lf-default-dev-key}
    secret-key: ${LANGFUSE_SECRET_KEY:sk-lf-default-dev-key}
    host: ${LANGFUSE_HOST:https://cloud.langfuse.com}
```

---

## 3. Mã Nguồn Java Sau Khi Refactor Tối Ưu

### 3.1. Cấu hình Langfuse (`LangfuseConfig.java`)

```java
package com.rikkeipay.config;

import io.langfuse.client.LangfuseClient;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class LangfuseConfig {

    @Bean
    @ConfigurationProperties(prefix = "rikkeipay.langfuse")
    public LangfuseProperties langfuseProperties() {
        return new LangfuseProperties();
    }

    @Bean
    public LangfuseClient langfuseClient(LangfuseProperties properties) {
        return new LangfuseClient(
            properties.getPublicKey(),
            properties.getSecretKey(),
            properties.getHost()
        );
    }

    public static class LangfuseProperties {
        private String publicKey;
        private String secretKey;
        private String host;

        public String getPublicKey() {
            return publicKey;
        }

        public void setPublicKey(String publicKey) {
            this.publicKey = publicKey;
        }

        public String getSecretKey() {
            return secretKey;
        }

        public void setSecretKey(String secretKey) {
            this.secretKey = secretKey;
        }

        public String getHost() {
            return host;
        }

        public void setHost(String host) {
            this.host = host;
        }
    }
}
```

### 3.2. Dịch vụ chuyển tiền (`TransferService.java`)

```java
package com.rikkeipay.service;

import io.langfuse.client.LangfuseClient;
import io.langfuse.client.model.Trace;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class TransferService {

    private static final Logger log = LoggerFactory.getLogger(TransferService.class);

    @Autowired
    private LangfuseClient langfuseClient;

    public void processTransfer(String user, String toAccount, double amount, String sessionId, String userId) {
        String maskedUser = maskPii(user, PiiType.NAME);
        String maskedToAccount = maskPii(toAccount, PiiType.ACCOUNT_NUMBER);

        String maskedInput = String.format("User %s chuyển tiền cho %s số tiền %s", maskedUser, maskedToAccount, amount);
        String maskedOutput = String.format("Thành công chuyển khoản %s từ %s sang %s", amount, maskedUser, maskedToAccount);

        log.info("Bắt đầu xử lý giao dịch chuyển tiền. Session: [{}], User: [{}], Amount: [{}]", sessionId, maskedUser, amount);

        Trace trace = langfuseClient.trace(new Trace()
            .name("bank-transfer")
            .userId(userId)
            .sessionId(sessionId)
            .input(maskedInput)
        );

        try {
            log.debug("Đang thực hiện chuyển tiền từ tài khoản nguồn sang tài khoản đích...");
            
            trace.output(maskedOutput);
            log.info("Xử lý giao dịch chuyển tiền thành công. Session: [{}]", sessionId);
            
        } catch (Exception e) {
            log.error("Lỗi xảy ra trong quá trình xử lý giao dịch chuyển tiền. Session: [{}]", sessionId, e);
            trace.output("Giao dịch thất bại: " + e.getMessage());
            throw e;
        }
    }

    private String maskPii(String value, PiiType type) {
        if (value == null || value.isBlank()) {
            return "";
        }
        value = value.trim();
        int len = value.length();

        if (type == PiiType.NAME) {
            if (len <= 2) {
                return "*".repeat(len);
            }
            return value.charAt(0) + "*".repeat(len - 2) + value.charAt(len - 1);
        } else if (type == PiiType.ACCOUNT_NUMBER) {
            if (len <= 4) {
                return "****";
            }
            return value.substring(0, 2) + "*".repeat(len - 4) + value.substring(len - 2);
        }
        return "***";
    }

    private enum PiiType {
        NAME,
        ACCOUNT_NUMBER
    }
}
```
