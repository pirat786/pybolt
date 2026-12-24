"""Synthetic benchmark app for comparing PyBolt vs PyInstaller."""
import sys
import numpy as np
from PIL import Image
from PyQt6.QtWidgets import QApplication, QLabel, QMainWindow


def main() -> None:
    if "--cli-check" in sys.argv:
        arr = np.zeros((64, 64, 3), dtype=np.uint8)
        img = Image.fromarray(arr)
        print(f"OK size={img.size}")
        return

    app = QApplication(sys.argv)
    win = QMainWindow()
    win.setWindowTitle("PyBolt Synthetic Demo")
    win.resize(480, 220)
    win.setCentralWidget(QLabel("Hello from PyBolt Synthetic Demo!"))
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
