"""Optional native desktop. CLI-only installations do not import Qt."""


def main():
    from .window import launch

    return launch()
