"""Java (Maven/Gradle, Spring Boot, JUnit) and .NET (dotnet CLI, NUnit/xUnit/MSTest) detection."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from ..model import CommandKind, Component, Status
from ..scanner import RepoInventory, join
from .base import cmd, component_name, ev, finding


def _strip_ns(root: ET.Element) -> None:
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]


def detect_java(inv: RepoInventory) -> list[Component]:
    comps: list[Component] = []
    poms = sorted(inv.glob_name("pom.xml"))
    gradles = sorted(set(inv.glob_name("build.gradle") + inv.glob_name("build.gradle.kts")))
    # Only take top-most build files (multi-module builds are driven from the root).
    def top_level(files: list[str]) -> list[str]:
        dirs = sorted({f.rsplit("/", 1)[0] if "/" in f else "." for f in files}, key=lambda d: d.count("/"))
        keep: list[str] = []
        for d in dirs:
            if not any(k == "." or d.startswith(k + "/") for k in keep):
                keep.append(d)
        return keep

    for base in top_level(poms):
        pom_f = join(base, "pom.xml")
        text = inv.read_text(pom_f) or ""
        comp = Component(name=component_name(base, "java-app"), path=base, ecosystem="java",
                         runtime="java", language="Java", package_manager="maven", role="backend")
        try:
            root = ET.fromstring(text)
            _strip_ns(root)
        except ET.ParseError:
            comp.warnings.append(f"{pom_f} is not valid XML.")
            comps.append(comp)
            continue
        aid = root.findtext("artifactId")
        if aid and base == ".":
            comp.name = aid
        parent_aid = root.findtext("parent/artifactId") or ""
        dep_ids = [d.findtext("artifactId") or "" for d in root.iter("dependency")]
        if "spring-boot" in parent_aid or any(d.startswith("spring-boot-starter") for d in dep_ids):
            comp.frameworks.append("Spring Boot")
            comp.findings.append(finding("Framework", "Spring Boot", Status.CONFIRMED, 0.9,
                                         ev(pom_f, text, "spring-boot", "spring-boot parent/starter"),
                                         component=comp.name))
        if any(d.startswith("junit") or d in ("spring-boot-starter-test",) for d in dep_ids):
            comp.test_frameworks.append("JUnit")
        jv = root.findtext("properties/java.version") or root.findtext("properties/maven.compiler.release") \
            or root.findtext("properties/maven.compiler.source")
        if jv:
            comp.runtime_version, comp.runtime_version_status = jv.strip(), Status.CONFIRMED
            comp.findings.append(finding("Runtime", f"Java {jv.strip()}", Status.CONFIRMED, 0.9,
                                         ev(pom_f, text, jv.strip(), "java.version"), component=comp.name))
        mvn = "./mvnw" if inv.exists(join(base, "mvnw")) else "mvn"
        src = ev(join(base, "mvnw") if mvn == "./mvnw" else pom_f, detail="Maven wrapper" if mvn == "./mvnw" else "pom.xml")
        comp.findings.append(finding("Package Manager", "Maven", Status.CONFIRMED, 0.95, src, component=comp.name))
        if mvn == "mvn":
            comp.warnings.append("No Maven wrapper (mvnw); the pipeline relies on the runner's Maven version.")
        comp.commands[CommandKind.INSTALL] = cmd(CommandKind.INSTALL, f"{mvn} -B -ntp dependency:go-offline", base,
                                                 Status.INFERRED, 0.7, src)
        has_tests = any(f.startswith(join(base, "src/test/") if base != "." else "src/test/") for f in inv.files)
        if has_tests:
            comp.commands[CommandKind.UNIT_TEST] = cmd(CommandKind.UNIT_TEST, f"{mvn} -B -ntp test", base,
                                                       Status.CONFIRMED, 0.85, src, ev(join(base, "src/test"), detail="test sources"))
        comp.commands[CommandKind.BUILD] = cmd(CommandKind.BUILD, f"{mvn} -B -ntp package -DskipTests", base,
                                               Status.CONFIRMED, 0.85, src)
        comp.artifact_paths.append(join(base, "target/*.jar"))
        if inv.exists(join(base, "Dockerfile")):
            comp.dockerfile = join(base, "Dockerfile")
        comps.append(comp)

    for base in top_level(gradles):
        if any(c.path == base for c in comps):
            continue
        gf = join(base, "build.gradle") if inv.exists(join(base, "build.gradle")) else join(base, "build.gradle.kts")
        text = inv.read_text(gf) or ""
        comp = Component(name=component_name(base, "java-app"), path=base, ecosystem="java", runtime="java",
                         language="Kotlin" if gf.endswith(".kts") and "kotlin(" in text else "Java",
                         package_manager="gradle", role="backend")
        if "org.springframework.boot" in text:
            comp.frameworks.append("Spring Boot")
            comp.findings.append(finding("Framework", "Spring Boot", Status.CONFIRMED, 0.9,
                                         ev(gf, text, "org.springframework.boot"), component=comp.name))
        if "junit" in text.lower():
            comp.test_frameworks.append("JUnit")
        m = re.search(r"JavaLanguageVersion\.of\((\d+)\)|sourceCompatibility\s*=\s*['\"]?(?:JavaVersion\.VERSION_)?(\d+)", text)
        if m:
            v = m.group(1) or m.group(2)
            comp.runtime_version, comp.runtime_version_status = v, Status.CONFIRMED
            comp.findings.append(finding("Runtime", f"Java {v}", Status.CONFIRMED, 0.85, ev(gf, text, v), component=comp.name))
        gw = "./gradlew" if inv.exists(join(base, "gradlew")) else "gradle"
        src = ev(join(base, "gradlew") if gw == "./gradlew" else gf, detail="Gradle")
        comp.findings.append(finding("Package Manager", "Gradle", Status.CONFIRMED, 0.95, src, component=comp.name))
        if gw == "gradle":
            comp.warnings.append("No Gradle wrapper (gradlew); the pipeline relies on the runner's Gradle version.")
        comp.commands[CommandKind.INSTALL] = cmd(CommandKind.INSTALL, f"{gw} dependencies --no-daemon", base,
                                                 Status.INFERRED, 0.7, src)
        if any(f.startswith(join(base, "src/test/") if base != "." else "src/test/") for f in inv.files):
            comp.commands[CommandKind.UNIT_TEST] = cmd(CommandKind.UNIT_TEST, f"{gw} test --no-daemon", base,
                                                       Status.CONFIRMED, 0.85, src)
        comp.commands[CommandKind.BUILD] = cmd(CommandKind.BUILD, f"{gw} assemble --no-daemon", base,
                                               Status.CONFIRMED, 0.85, src)
        comp.artifact_paths.append(join(base, "build/libs/*.jar"))
        if inv.exists(join(base, "Dockerfile")):
            comp.dockerfile = join(base, "Dockerfile")
        comps.append(comp)
    return comps


def detect_dotnet(inv: RepoInventory) -> list[Component]:
    slns = sorted(inv.with_suffix(".sln", ".slnx"))
    projs = sorted(inv.with_suffix(".csproj", ".fsproj", ".vbproj"))
    if not slns and not projs:
        return []
    target = slns[0] if slns else None
    base = (target.rsplit("/", 1)[0] if target and "/" in target else ".") if target else \
        (projs[0].rsplit("/", 1)[0] if "/" in projs[0] else ".")
    stem = target.rsplit("/", 1)[-1].rsplit(".", 1)[0] if target else "dotnet-app"
    comp = Component(name=component_name(base, stem), path=base, ecosystem="dotnet",
                     runtime="dotnet", language="C#", package_manager="dotnet")
    arg = (target.rsplit("/", 1)[-1] if target else projs[0][len(base) + 1:] if base != "." else projs[0])
    tfms: set[str] = set()
    test_projects: list[str] = []
    web = False
    for p in projs:
        text = inv.read_text(p) or ""
        for m in re.finditer(r"<TargetFrameworks?>([^<]+)</TargetFrameworks?>", text):
            tfms.update(t.strip() for t in m.group(1).split(";") if t.strip())
        if "Microsoft.NET.Sdk.Web" in text:
            web = True
        if re.search(r'Include="(Microsoft\.NET\.Test\.Sdk|NUnit|xunit|MSTest)', text, re.I):
            test_projects.append(p)
            if "NUnit" in text:
                comp.test_frameworks.append("NUnit")
            if "xunit" in text.lower():
                comp.test_frameworks.append("xUnit")
            if "MSTest" in text:
                comp.test_frameworks.append("MSTest")
    comp.test_frameworks = sorted(set(comp.test_frameworks))
    comp.role = "backend" if web else "library"
    if web:
        comp.frameworks.append("ASP.NET Core")
        web_proj = next(p for p in projs if "Microsoft.NET.Sdk.Web" in (inv.read_text(p) or ""))
        comp.findings.append(finding("Framework", "ASP.NET Core", Status.CONFIRMED, 0.9,
                                     ev(web_proj, inv.read_text(web_proj), "Microsoft.NET.Sdk.Web", "Web SDK"),
                                     component=comp.name))
    src = ev(target or projs[0], detail="solution" if target else "project")
    comp.findings.append(finding("Package Manager", "dotnet CLI", Status.CONFIRMED, 0.95, src, component=comp.name))
    versions = sorted({m.group(1) for t in tfms if (m := re.match(r"net(\d+\.\d+)", t))})
    if versions:
        comp.runtime_version = versions[-1] + ".x"
        comp.runtime_version_status = Status.CONFIRMED
        comp.findings.append(finding("Runtime", f".NET {versions[-1]}", Status.CONFIRMED, 0.9,
                                     ev(projs[0], detail=f"TargetFramework {', '.join(sorted(tfms))}"),
                                     component=comp.name))
    if inv.exists(join(base, "global.json")):
        m = re.search(r'"version"\s*:\s*"([^"]+)"', inv.read_text(join(base, "global.json")) or "")
        if m:
            comp.runtime_version = m.group(1)
            comp.runtime_version_status = Status.CONFIRMED
    lock = [p for p in inv.files if p.endswith("packages.lock.json")]
    comp.lockfile = lock[0] if lock else None
    restore = f"dotnet restore {arg}" + (" --locked-mode" if lock else "")
    comp.commands[CommandKind.INSTALL] = cmd(CommandKind.INSTALL, restore, base, Status.CONFIRMED, 0.9, src)
    comp.commands[CommandKind.BUILD] = cmd(CommandKind.BUILD, f"dotnet build {arg} --no-restore -c Release", base,
                                           Status.CONFIRMED, 0.9, src)
    if test_projects:
        comp.commands[CommandKind.UNIT_TEST] = cmd(
            CommandKind.UNIT_TEST,
            # The test job only restores first (each CI job starts clean), so it must build: --no-restore, not --no-build.
            f'dotnet test {arg} --no-restore -c Release --logger "trx;LogFileName=test-results.trx" --results-directory TestResults',
            base, Status.CONFIRMED, 0.9, ev(test_projects[0], detail="test project"))
    if not lock:
        comp.warnings.append("No packages.lock.json: NuGet restore is not locked (enable RestorePackagesWithLockFile).")
    if inv.exists(join(base, "Dockerfile")):
        comp.dockerfile = join(base, "Dockerfile")
    return [comp]
