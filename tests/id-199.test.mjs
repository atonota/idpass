import test from 'node:test'
import {execFileSync} from 'node:child_process'
import {copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'

test('ID-199: Spring Security yalnız doğrulanmış dönüşte oturum açar', () => {
  const cwd = mkdtempSync(join(tmpdir(), 'idpass-spring-'))
  try {
    for (const [source, file] of [['main', 'login.java'], ['test', 'IdpassLoginTest.java']]) {
      const dir = join(cwd, 'src', source, 'java', 'dev', 'idpass')
      mkdirSync(dir, {recursive: true})
      copyFileSync(new URL('../sdk/java/' + file, import.meta.url), join(dir, file))
    }
    writeFileSync(join(cwd, 'pom.xml'), pom)
    execFileSync('mvn', ['-B', '-ntp', '-q', '-DfailIfNoTests=true', 'test'], {cwd, stdio: 'inherit'})
  } finally {
    rmSync(cwd, {recursive: true, force: true})
  }
})

const pom = `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>dev.idpass</groupId><artifactId>login-test</artifactId><version>1</version>
  <properties>
    <maven.compiler.release>17</maven.compiler.release>
    <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding>
  </properties>
  <dependencies>
    ${[
      ['org.springframework.security', 'spring-security-config', '7.0.10'],
      ['org.springframework.security', 'spring-security-oauth2-client', '7.0.10'],
      ['org.springframework.security', 'spring-security-oauth2-jose', '7.0.10'],
      ['org.springframework.security', 'spring-security-test', '7.0.10'],
      ['org.springframework', 'spring-webmvc', '7.0.12'],
      ['tools.jackson.core', 'jackson-databind', '3.0.4'],
      ['jakarta.servlet', 'jakarta.servlet-api', '6.1.0'],
      ['org.junit.jupiter', 'junit-jupiter', '5.13.4'],
    ].map(([group, artifact, version]) => `
    <dependency>
      <groupId>${group}</groupId><artifactId>${artifact}</artifactId><version>${version}</version>
    </dependency>`).join('')}
  </dependencies>
  <build><plugins>
    <plugin><artifactId>maven-compiler-plugin</artifactId><version>3.14.1</version></plugin>
    <plugin><artifactId>maven-surefire-plugin</artifactId><version>3.5.4</version></plugin>
  </plugins></build>
</project>`
