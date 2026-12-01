package org.example;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryMXBean;
import java.util.ArrayList;
import java.util.List;
import java.util.Arrays;

// 필요한 SQLiteConnection 및 AESCipher 클래스는 org.example 패키지에 있다고 가정합니다.
// SQLiteConnection 클래스에는 static Connection connect() 메서드가 있어야 합니다.

/**
 * SQLite 데이터베이스에 저장된 데이터를 AES 암호화/복호화하는 성능을 측정하는 벤치마크 클래스입니다.
 * MySQL 벤치마크 클래스를 기반으로 SQLite 연결에 맞게 수정되었습니다.
 */
public class SQLiteAESBenchmark {

    private static final int WARMUP_ITERATIONS = 50;
    private static final int BENCHMARK_ITERATIONS = 1000;
    private static final String SELECT_SQL = "SELECT 튜플 이름 FROM 테이블 이름";
    private static final int MAX_IMAGE_SIZE_BYTES = 1048576; // 1 MB

    public static void main(String[] args) {
        System.out.println("--- SQLite AES 암호화 벤치마크 ---");
        System.out.println("AES는 대용량 데이터 암호화에 적합합니다.");
        System.out.printf("1MB(%d bytes)를 초과하는 데이터는 건너뜁니다.\n\n", MAX_IMAGE_SIZE_BYTES);

        try {
            benchmark();
        } catch (Exception e) {
            System.err.println("벤치마크 실행 중 오류가 발생했습니다: " + e.getMessage());
            e.printStackTrace();
        }
    }

    public static void benchmark() throws Exception {
        System.out.println("SQLite AES 암호화/복호화 벤치마크를 시작합니다...");
        System.out.printf("워밍업 단계: %d회 반복.\n", WARMUP_ITERATIONS);
        System.out.printf("벤치마크 단계: %d회 반복.\n", BENCHMARK_ITERATIONS);

        List<Long> encryptionTimes = new ArrayList<>();
        List<Long> decryptionTimes = new ArrayList<>();
        List<Long> perIterationMemoryIncreases = new ArrayList<>();

        MemoryMXBean memoryBean = ManagementFactory.getMemoryMXBean();
        System.gc();
        long initialOverallHeapMemory = memoryBean.getHeapMemoryUsage().getUsed();
        int totalProcessedImages = 0;

        // AESCipher 인스턴스는 루프 바깥에서 한 번만 생성
        AESCipher aesCipher = new AESCipher();

        // --- 워밍업 및 실제 벤치마크 통합 루프 ---
        for (int i = 0; i < WARMUP_ITERATIONS + BENCHMARK_ITERATIONS; i++) {
            boolean isWarmup = i < WARMUP_ITERATIONS;
            if (!isWarmup) {
                System.out.println("\n--- 벤치마크 반복 " + (i - WARMUP_ITERATIONS + 1) + "회차 ---");
            } else if (i == 0) {
                System.out.println("워밍업 시작...");
            }

            long currentIterationEncryptionTime = 0;
            long currentIterationDecryptionTime = 0;
            long currentIterationMemoryUsage = 0;
            int currentIterationImagesCount = 0;

            // try-with-resources를 사용하여 JDBC 리소스를 안전하게 관리합니다.
            // SQLiteConnection.connect()를 사용하여 연결합니다.
            try (Connection conn = SQLiteConnection.connect();
                 PreparedStatement stmt = conn.prepareStatement(SELECT_SQL);
                 ResultSet rs = stmt.executeQuery()) {

                while (rs.next()) {
                    byte[] originalImageData = rs.getBytes("튜플 이름");

                    if (originalImageData.length > MAX_IMAGE_SIZE_BYTES) {
                        if (!isWarmup) {
                            System.out.printf("경고: 이미지 크기 %d bytes. 1MB 초과로 건너뜁니다.\n", originalImageData.length);
                        }
                        continue;
                    }

                    long beforeOperationMemory = memoryBean.getHeapMemoryUsage().getUsed();

                    // --- 1. 암호화 벤치마크 ---
                    long startTimeEncryption = System.nanoTime();
                    byte[] encryptedData = aesCipher.encrypt(originalImageData);
                    long encryptionTime = System.nanoTime() - startTimeEncryption;
                    currentIterationEncryptionTime += encryptionTime;

                    // --- 2. 복호화 벤치마크 ---
                    long startTimeDecryption = System.nanoTime();
                    byte[] decryptedData = aesCipher.decrypt(encryptedData);
                    long decryptionTime = System.nanoTime() - startTimeDecryption;
                    currentIterationDecryptionTime += decryptionTime;

                    // --- 3. 데이터 무결성 검증 ---
                    if (!Arrays.equals(originalImageData, decryptedData)) {
                        throw new IllegalStateException("FATAL: 복호화된 데이터가 원본과 일치하지 않습니다!");
                    }

                    long afterOperationMemory = memoryBean.getHeapMemoryUsage().getUsed();
                    currentIterationMemoryUsage += Math.max(0, afterOperationMemory - beforeOperationMemory);

                    currentIterationImagesCount++;
                }

            } catch (SQLException e) {
                System.err.println("Database error during iteration: " + e.getMessage());
                throw e; // 예외 전파
            }

            // 벤치마크 결과만 누적
            if (!isWarmup) {
                encryptionTimes.add(currentIterationEncryptionTime);
                decryptionTimes.add(currentIterationDecryptionTime);
                perIterationMemoryIncreases.add(currentIterationMemoryUsage);
            }
            totalProcessedImages = currentIterationImagesCount;
        }

        System.out.println("\n벤치마크 측정 완료.");

        // --- 최종 결과 출력 ---
        System.gc();
        long finalOverallHeapMemory = memoryBean.getHeapMemoryUsage().getUsed();
        long overallMemoryIncrease = Math.max(0, finalOverallHeapMemory - initialOverallHeapMemory);

        // 평균 계산
        double avgEncryptionTime = encryptionTimes.stream().mapToLong(Long::longValue).average().orElse(0.0);
        double avgDecryptionTime = decryptionTimes.stream().mapToLong(Long::longValue).average().orElse(0.0);
        double avgPerIterationMemoryIncrease = perIterationMemoryIncreases.stream().mapToLong(Long::longValue).average().orElse(0.0);


        System.out.println("\n--- 최종 SQLite AES 벤치마크 평균 결과 ---");
        System.out.printf("처리된 이미지 수 (각 회차당): %d개%n", totalProcessedImages);
        System.out.printf("전체 데이터셋 처리 당 평균 암호화 시간: %.3f ms%n", (avgEncryptionTime / 1_000_000.0));
        System.out.printf("전체 데이터셋 처리 당 평균 복호화 시간: %.3f ms%n", (avgDecryptionTime / 1_000_000.0));
        System.out.printf("이미지당 평균 암호화 시간: %.6f ms%n", (avgEncryptionTime / totalProcessedImages / 1_000_000.0));
        System.out.printf("이미지당 평균 복호화 시간: %.6f ms%n", (avgDecryptionTime / totalProcessedImages / 1_000_000.0));
        System.out.printf("평균 메모리 사용량 변화 (데이터셋 한 바퀴 처리당): %.3f MB%n", (avgPerIterationMemoryIncrease / (1024.0 * 1024.0)));
        System.out.printf("벤치마크 전체 동안의 총 힙 메모리 사용량 증가: %.3f MB%n", (double) overallMemoryIncrease / (1024.0 * 1024.0));
    }

}
