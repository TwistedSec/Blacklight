
import sys
from pathlib import Path

import blacklight
from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QIcon, QPixmap
from PySide6.QtWidgets import QApplication, QSplashScreen

from blacklight.ui.main_window import BlacklightWindow


def main():
    app = QApplication(sys.argv)

    assets_dir = Path(blacklight.__file__).resolve().parent / "assets"

    # Use Blacklight branding for the GUI and Windows taskbar.
    icon_path = assets_dir / "Blacklight_Tight.ico"
    app.setWindowIcon(QIcon(str(icon_path)))

    splash_path = assets_dir / "Blacklight_Splash.png"

    pixmap = QPixmap(str(splash_path))
    window = None

    if pixmap.isNull():
        print(f"Unable to load splash screen: {splash_path}")
        window = BlacklightWindow()
        window.show()
    else:
        # Resize the splash without distorting the image.
        pixmap = pixmap.scaled(
            900,
            650,
            Qt.KeepAspectRatio,
            Qt.SmoothTransformation
        )

        splash = QSplashScreen(pixmap)
        splash.show()

        def launch_blacklight():
            nonlocal window

            window = BlacklightWindow()
            window.show()
            splash.finish(window)

        # Display splash for 3 seconds.
        QTimer.singleShot(3000, launch_blacklight)

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
