
import cv2
from ultralytics import YOLO

class IntruderDetector:

    def __init__(self):
        self.model = YOLO("yolo11n.pt")

    def detect_person(self, frame, confidence=0.45):

        results = self.model(
            frame,
            conf=confidence,
            verbose=False
        )

        person_count = 0

        for result in results:
            for box in result.boxes:

                class_id = int(box.cls[0])

                if class_id == 0:

                    person_count += 1

                    x1, y1, x2, y2 = map(int, box.xyxy[0])

                    cv2.rectangle(
                        frame,
                        (x1, y1),
                        (x2, y2),
                        (0, 255, 0),
                        2
                    )

                    cv2.putText(
                        frame,
                        "Person",
                        (x1, y1 - 10),
                        cv2.FONT_HERSHEY_SIMPLEX,
                        0.7,
                        (0, 255, 0),
                        2
                    )

        return frame, person_count
