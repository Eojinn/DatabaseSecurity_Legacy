# Database_Security

> 데이터 유형(텍스트 / 이미지)과 데이터베이스 시스템(MySQL / SQLite)에 따른 암호 시스템(AES / RSA / Hybrid) 성능 비교

데이터베이스에 저장된 데이터를 불러와 **AES**, **RSA**, **Hybrid(AES + RSA)** 방식으로 암·복호화하고, 각 조합에서의 **암호화 시간, 복호화 시간, 힙 메모리 사용량**을 측정하는 Java 벤치마크 프로젝트입니다.

---

## 실험 구성

데이터 유형 2가지 × DBMS 2가지 × 암호 방식 3가지, 총 **12가지 조합**을 비교합니다.

| 데이터 유형 | DBMS | AES | RSA | Hybrid |
|---|---|---|---|---|
| 텍스트 (`TextFile/`) | MySQL | `MySQLAESBenchmark` | `MySQLRSABenchmark` | `MySQLHybridBenchmark` |
| 텍스트 (`TextFile/`) | SQLite | `SQLiteAESBenchmark` | `SQLiteRSABenchmark` | `SQLiteHybridBenchmark` |
| 이미지 (`ImageFile/`) | MySQL | `MySQLAESBenchmark` | `MySQLRSABenchmark` | `MySQLHybridBenchmark` |
| 이미지 (`ImageFile/`) | SQLite | `SQLiteAESBenchmark` | `SQLiteRSABenchmark` | `SQLiteHybridBenchmark` |

---

## 프로젝트 구조

```
DatabaseSecurity_Legacy/
├── TextFile/                    # 텍스트 데이터 벤치마크
│   ├── AESCipher.java           # AES-128/CBC/PKCS5Padding
│   ├── RSACipher.java           # RSA-2048/ECB/PKCS1Padding
│   ├── HybridCipher.java        # 일회용 AES 키 + RSA 키 암호화
│   ├── MySQLConnection.java     # MySQL 연결, 테이블 생성, 샘플 데이터 삽입
│   ├── SQLiteConnection.java    # SQLite 연결, 테이블 생성, 샘플 데이터 삽입
│   ├── MySQLAESBenchmark.java
│   ├── MySQLRSABenchmark.java
│   ├── MySQLHybridBenchmark.java
│   ├── SQLiteAESBenchmark.java
│   ├── SQLiteRSABenchmark.java
│   └── SQLiteHybridBenchmark.java
├── ImageFile/                   # 이미지(BLOB) 데이터 벤치마크
│   ├── AESCipher.java
│   ├── RSACipher.java
│   ├── HybridCipher.java        # 세션키 + 송신자 서명 + 무결성 검증값 포함
│   ├── MySQLConnection.java     # 정적 유틸리티 클래스
│   ├── SQLiteConnection.java    # 정적 유틸리티 클래스
│   └── (Benchmark 6종)
├── .idea/, DatabaseSecurity_Legacy.iml   # IntelliJ 프로젝트 설정
└── README.md
```

---

## 암호 방식

### AES
- `AES/CBC/PKCS5Padding`, 128비트 키, 16바이트 랜덤 IV
- 객체 생성 시 키·IV를 한 번 만들고 모든 데이터에 재사용합니다.

### RSA
- `RSA/ECB/PKCS1Padding`, 2048비트 키
- 한 번에 암호화할 수 있는 크기가 **최대 245바이트**(256 − 11)로 제한됩니다.
  - 텍스트: 데이터를 245바이트 단위 청크로 나눠 각각 암호화한 뒤 이어 붙입니다.
  - 이미지: 245바이트를 넘는 이미지는 **앞 245바이트만 잘라서** 암호화합니다. 따라서 이미지 RSA 결과는 전체 파일 암호화 성능이 아니라는 점에 유의해야 합니다.

### Hybrid
- **텍스트 버전** (`TextFile/HybridCipher.java`)
  1. 암호화할 때마다 일회용 AES-128 키와 IV를 생성
  2. AES로 데이터 암호화
  3. RSA 공개키로 AES 키 + IV(32바이트)를 암호화
  4. 출력 형식: `[암호화된 키 길이(4B)] [암호화된 키/IV] [암호화된 데이터]`
- **이미지 버전** (`ImageFile/HybridCipher.java`) — 키 합의 프로토콜 형태로 확장
  1. 송신자·수신자 RSA-2048 키 쌍을 각각 생성
  2. 난수 α를 수신자 공개키로 암호화하고 송신자 비밀키로 서명(`SHA256withRSA`) → 암호문 `C`
  3. `SHA-256(α)`의 앞 16바이트를 AES 세션키 `K`로 사용
  4. `K`로 이미지를 암호화 → `C_M = [IV || 암호문]`
  5. 무결성 검증값 `V = SHA-256(PK_R || PK_S || C || C_M)`
  6. 출력 형식: `[C || C_M || V]`
  7. 복호화 시 서명 검증 → α 복원 → 세션키 재계산 → 복호화 → `V` 재계산 후 비교

---

## 측정 방식

- **워밍업 50회** 후 **본 측정 1,000회** 반복 (JIT 컴파일 영향 제거 목적)
- 시간: `System.nanoTime()`으로 암호화/복호화를 각각 측정, ms 단위 평균 출력
- 메모리: `MemoryMXBean`의 힙 사용량 변화량을 MB 단위로 출력
- 텍스트 데이터
  - AES: `category` 컬럼 문자열을 그대로 사용
  - RSA·Hybrid: `category`와 `value`를 이어 붙인 문자열을 **50회 반복**해 데이터 크기를 키움
- 이미지 데이터
  - BLOB 컬럼을 `rs.getBytes()`로 읽어 바이트 배열 그대로 암호화
  - AES·Hybrid는 **1MB를 넘는 이미지는 건너뜀**

### 출력 예시 항목
- 평균 암호화 시간 / 평균 복호화 시간 (데이터셋 1회 처리 기준, 이미지 벤치마크는 건당 평균도 출력)
- 평균 메모리 사용량 변화
- 벤치마크 전체 동안의 총 힙 메모리 증가량

---

## 실행 환경

- **JDK 21** (IntelliJ 설정 기준, `String.repeat()` 때문에 최소 JDK 11 이상 필요)
- **MySQL** + MySQL Connector/J (`com.mysql.cj.jdbc.Driver`)
- **SQLite** + SQLite JDBC (`org.xerial:sqlite-jdbc`)
- 빌드 도구 설정 파일(`pom.xml`, `build.gradle`)은 포함되어 있지 않으므로, JDBC 드라이버 JAR를 직접 클래스패스에 추가하거나 Maven/Gradle 프로젝트를 구성해야 합니다.

Maven을 사용하는 경우 예시:

```xml
<dependencies>
    <dependency>
        <groupId>com.mysql</groupId>
        <artifactId>mysql-connector-j</artifactId>
        <version>8.4.0</version>
    </dependency>
    <dependency>
        <groupId>org.xerial</groupId>
        <artifactId>sqlite-jdbc</artifactId>
        <version>3.46.0.0</version>
    </dependency>
</dependencies>
```

---

## 실행 전 설정

> ⚠️ 데이터베이스 주소와 이름, 데이터셋(테이블·컬럼) 이름과 파일 경로, JDBC 등 환경 설정을 직접 바꿔야 실행됩니다.

### TextFile
| 항목 | 위치 | 기본값 |
|---|---|---|
| MySQL URL·계정 | 각 `MySQL*Benchmark.java`의 `main` | `jdbc:mysql://localhost:3306/example_db`, `sample_user` / `sample_password` |
| SQLite 파일 경로 | 각 `SQLite*Benchmark.java`의 `main` | `jdbc:sqlite:/path/to/example_db.db` |
| 테이블 | `example_data (id, category, value)` | 테이블이 없으면 자동 생성, 비어 있으면 샘플 5건(`Alpha`~`Epsilon`) 삽입 |

### ImageFile
| 항목 | 위치 | 수정할 값 |
|---|---|---|
| MySQL 접속 정보 | `MySQLConnection.java` | `DB_URL`, `USER`, `PASSWORD` |
| SQLite 파일 | `SQLiteConnection.java` | `DB_URL` (`jdbc:sqlite:데이터베이스 이름`) |
| 조회 쿼리 | 각 `*Benchmark.java` | `"SELECT 튜플 이름 FROM 테이블 이름"` → 실제 컬럼·테이블명 |
| BLOB 컬럼명 | 각 `*Benchmark.java` | `rs.getBytes("튜플 이름")` |
| RSA 테이블명 | `MySQLRSABenchmark`, `SQLiteRSABenchmark` | `TABLE_NAME` |

이미지 벤치마크는 **이미지가 BLOB 형태로 이미 저장된 테이블**을 전제로 합니다.

---

## 실행 방법

1. `TextFile/`과 `ImageFile/`은 모두 `package org.example`을 쓰고 클래스 이름도 같으므로, **두 폴더를 같은 소스 루트에 함께 두지 말고** 따로 실행해야 합니다.
2. 실행할 폴더의 파일을 `src/main/java/org/example/`(또는 `org/example` 패키지 경로)에 넣습니다.
3. 위 [실행 전 설정](#실행-전-설정)대로 DB 정보와 테이블·컬럼명을 수정합니다.
4. 원하는 `*Benchmark` 클래스의 `main`을 실행합니다.

명령줄로 실행하는 예시:

```bash
mkdir -p out
javac -cp "lib/*" -d out TextFile/*.java
java  -cp "out:lib/*" org.example.MySQLAESBenchmark
# Windows에서는 클래스패스 구분자를 ';'로 사용
```

---

## 참고 사항

- `TextFile`의 벤치마크 클래스들은 연결·암호 클래스를 **내부 정적 클래스로 함께 포함**하고 있어 파일 하나만으로도 실행할 수 있습니다. 같은 폴더의 `AESCipher.java`, `MySQLConnection.java` 등은 독립된 버전입니다.
- 벤치마크용으로 키를 메모리에서 생성하고 저장하지 않습니다. 프로그램이 끝나면 암호화된 데이터는 복호화할 수 없습니다.
- AES는 키·IV를 재사용하고, RSA는 `ECB/PKCS1Padding`을 사용하는 등 **성능 비교를 위한 구성**이며 실제 서비스용 보안 설정으로 그대로 쓰기에는 적합하지 않습니다.
