# Stage 1: Build HoneyGrid fat JAR with Maven
FROM maven:3.9.9-eclipse-temurin-17 AS builder
WORKDIR /build
COPY pom.xml .
RUN mvn -B -q dependency:go-offline
COPY src ./src
RUN mvn -B -q clean package -DskipTests

# Stage 2: Lightweight JDK 17 runtime (includes keytool for auto TLS keystore)
FROM eclipse-temurin:17-jdk
WORKDIR /app
COPY --from=builder /build/target/honeygrid-all.jar /app/honeygrid-all.jar
RUN mkdir -p /app/logs /app/certs
ENTRYPOINT ["java", "-cp", "/app/honeygrid-all.jar"]
CMD ["com.honeygrid.manager.ManagerMain"]
