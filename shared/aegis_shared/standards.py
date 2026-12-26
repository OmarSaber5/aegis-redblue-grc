"""
Pre-loaded core regulatory knowledge base (M08-01).

A compact but *real* structured control baseline for the six mandated frameworks.
Each control carries genuine clause text so the cross-framework mapper (M09) and
RAG ingestion (M08) operate on substance, not placeholders. This is a teaching
baseline, not the full normative text of each standard.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Control:
    framework: str
    clause: str
    title: str
    text: str
    tags: tuple[str, ...] = field(default_factory=tuple)

    @property
    def uid(self) -> str:
        return f"{self.framework}:{self.clause}"


CONTROLS: list[Control] = [
    # --- ISO/IEC 27001:2022 Annex A ---------------------------------------- #
    Control("ISO27001", "A.5.15", "Access control",
            "Rules to control physical and logical access to information and other "
            "associated assets shall be established and implemented based on business "
            "and information security requirements.",
            ("access-control", "authorization", "rbac")),
    Control("ISO27001", "A.8.2", "Privileged access rights",
            "The allocation and use of privileged access rights shall be restricted "
            "and managed.", ("access-control", "privilege", "least-privilege")),
    Control("ISO27001", "A.8.8", "Management of technical vulnerabilities",
            "Information about technical vulnerabilities of information systems in use "
            "shall be obtained, the organization's exposure evaluated and appropriate "
            "measures taken.", ("vulnerability", "patch", "assessment")),
    Control("ISO27001", "A.8.15", "Logging",
            "Logs that record activities, exceptions, faults and other relevant events "
            "shall be produced, stored, protected and analysed.",
            ("logging", "monitoring", "audit")),
    Control("ISO27001", "A.5.24", "Information security incident management planning",
            "The organization shall plan and prepare for managing information security "
            "incidents by defining, establishing and communicating processes, roles and "
            "responsibilities.", ("incident", "response", "soc")),
    Control("ISO27001", "A.8.16", "Monitoring activities",
            "Networks, systems and applications shall be monitored for anomalous "
            "behaviour and appropriate actions taken to evaluate potential incidents.",
            ("monitoring", "detection", "anomaly")),

    # --- ISO/IEC 42001:2023 (AI management) -------------------------------- #
    Control("ISO42001", "6.1.2", "AI risk assessment",
            "The organization shall define and apply an AI risk assessment process that "
            "identifies risks related to the development and use of AI systems.",
            ("ai-governance", "risk", "assessment")),
    Control("ISO42001", "8.3", "AI system impact assessment",
            "The organization shall assess impacts of AI systems to individuals and "
            "groups throughout the system life cycle.",
            ("ai-governance", "impact", "privacy")),
    Control("ISO42001", "B.6.2", "Data management for AI",
            "Controls for data quality, provenance and minimization shall be applied to "
            "data used by AI systems.", ("ai-governance", "data-minimization", "privacy")),

    # --- PCI-DSS v4.0 ------------------------------------------------------ #
    Control("PCI-DSS", "6.2.1", "Secure software development",
            "Bespoke and custom software are developed securely, based on industry "
            "standards and secure coding practices, to prevent common vulnerabilities.",
            ("sdlc", "vulnerability", "secure-coding")),
    Control("PCI-DSS", "8.3.1", "Strong authentication",
            "All user access to system components is authenticated via at least one "
            "authentication factor managed to strong requirements.",
            ("access-control", "authentication", "mfa")),
    Control("PCI-DSS", "10.2.1", "Audit logs",
            "Audit logs are enabled and active for all system components and capture all "
            "individual user access and actions.", ("logging", "audit", "monitoring")),
    Control("PCI-DSS", "3.2.1", "Minimize cardholder data storage",
            "Storage of account data is kept to a minimum through retention and disposal "
            "policies; data is not retained beyond what is required.",
            ("retention", "data-minimization", "privacy")),

    # --- GDPR (EU 2016/679) ------------------------------------------------ #
    Control("GDPR", "Art.17", "Right to erasure",
            "The data subject shall have the right to obtain erasure of personal data "
            "concerning him or her without undue delay where the data are no longer "
            "necessary.", ("privacy", "erasure", "retention", "data-subject-rights")),
    Control("GDPR", "Art.32", "Security of processing",
            "The controller and processor shall implement appropriate technical and "
            "organisational measures to ensure a level of security appropriate to the "
            "risk, including pseudonymisation and encryption.",
            ("security", "encryption", "risk")),
    Control("GDPR", "Art.33", "Breach notification to authority",
            "In the case of a personal data breach, the controller shall notify the "
            "supervisory authority not later than 72 hours after having become aware of "
            "it.", ("breach", "notification", "incident", "72-hours")),
    Control("GDPR", "Art.5-1e", "Storage limitation",
            "Personal data shall be kept in a form which permits identification of data "
            "subjects for no longer than is necessary for the purposes.",
            ("retention", "data-minimization", "privacy")),

    # --- NIST SP 800-53 Rev.5 ---------------------------------------------- #
    Control("NIST-800-53", "AC-6", "Least privilege",
            "The organization employs the principle of least privilege, allowing only "
            "authorized accesses necessary to accomplish assigned tasks.",
            ("access-control", "privilege", "least-privilege")),
    Control("NIST-800-53", "AU-2", "Event logging",
            "The organization identifies the types of events that the system is capable "
            "of logging in support of the audit function.", ("logging", "audit")),
    Control("NIST-800-53", "SI-4", "System monitoring",
            "The organization monitors the system to detect attacks, indicators of "
            "potential attacks, and unauthorized connections.",
            ("monitoring", "detection", "anomaly")),
    Control("NIST-800-53", "IR-4", "Incident handling",
            "The organization implements an incident handling capability for incidents "
            "that includes preparation, detection, analysis, containment, eradication "
            "and recovery.", ("incident", "response", "soc")),
    Control("NIST-800-53", "RA-5", "Vulnerability monitoring and scanning",
            "The organization monitors and scans for vulnerabilities in the system and "
            "hosted applications.", ("vulnerability", "assessment", "patch")),

    # --- Egypt PDPL (Law No. 151 of 2020) ---------------------------------- #
    Control("PDPL", "Art.2", "Data subject rights",
            "The data subject has the right to access, correct, erase and withdraw "
            "consent for the processing of personal data.",
            ("privacy", "erasure", "data-subject-rights", "consent")),
    Control("PDPL", "Art.7", "Controller security obligations",
            "The controller shall take the technical and organizational measures "
            "necessary to protect personal data and secure it.",
            ("security", "risk", "encryption")),
    Control("PDPL", "Art.8", "Breach notification",
            "The controller shall notify the competent centre of a personal data breach "
            "within 72 hours, and notify the data subject where the breach poses a high "
            "risk.", ("breach", "notification", "incident", "72-hours")),
    Control("PDPL", "Art.9", "Retention limitation",
            "Personal data shall not be retained for a period longer than necessary to "
            "fulfil the purpose for which it was collected.",
            ("retention", "data-minimization", "privacy")),
]


def by_framework() -> dict[str, list[Control]]:
    out: dict[str, list[Control]] = {}
    for c in CONTROLS:
        out.setdefault(c.framework, []).append(c)
    return out


FRAMEWORKS = sorted({c.framework for c in CONTROLS})
