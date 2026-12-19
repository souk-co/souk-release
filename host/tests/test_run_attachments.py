"""Which of a run's attachments go on its one message."""

from runtime_session import attachments_to_send


def files(*kinds):
    return [{"mime_type": kind} for kind in kinds]


def test_everything_that_fits_is_sent_in_order():
    sent, left_out = attachments_to_send(files("image/png", "text/plain"), 9)
    assert [index for index, _ in sent] == [1, 2] and left_out == 0


def test_images_are_kept_over_other_files_and_order_holds():
    sent, left_out = attachments_to_send(
        files("text/plain", "image/png", "text/plain", "image/jpeg"), 3
    )
    assert [index for index, _ in sent] == [1, 2, 4] and left_out == 1
