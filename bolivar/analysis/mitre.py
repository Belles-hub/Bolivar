"""Lista fixa de técnicas do MITRE ATT&CK aceitas.

O ATT&CK é um catálogo público de técnicas de ataque, cada uma com um código.
A IA só escolhe o código; o nome vem daqui, então ela não consegue inventar.
"""

TECHNIQUES = {
    "T1110": "Brute Force",
    "T1110.001": "Brute Force: Password Guessing",
    "T1110.003": "Brute Force: Password Spraying",
    "T1078": "Valid Accounts",
    "T1021.004": "Remote Services: SSH",
}

ALLOWED_BY_RULE = {
    "brute_force_ssh": ("T1110", "T1110.001", "T1110.003"),
    "success_after_failures": ("T1078", "T1110", "T1110.001", "T1110.003", "T1021.004"),
}
