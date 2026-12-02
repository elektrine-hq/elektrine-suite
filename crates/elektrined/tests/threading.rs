use elektrined::threading::{JwzThreader, MessageHeader};

#[test]
fn jwz_thread_reconstruction() {
    let msg1 = MessageHeader {
        message_id: "<root@example.com>".to_string(),
        in_reply_to: None,
        references: vec![],
        subject: "Thread Root".to_string(),
        timestamp: 100,
    };

    let msg2 = MessageHeader {
        message_id: "<reply1@example.com>".to_string(),
        in_reply_to: Some("<root@example.com>".to_string()),
        references: vec!["<root@example.com>".to_string()],
        subject: "Re: Thread Root".to_string(),
        timestamp: 200,
    };

    let msg3 = MessageHeader {
        message_id: "<reply2@example.com>".to_string(),
        in_reply_to: Some("<reply1@example.com>".to_string()),
        references: vec![
            "<root@example.com>".to_string(),
            "<reply1@example.com>".to_string(),
        ],
        subject: "Re: Re: Thread Root".to_string(),
        timestamp: 300,
    };

    let msg4 = MessageHeader {
        message_id: "<other@example.com>".to_string(),
        in_reply_to: None,
        references: vec![],
        subject: "Unrelated Thread".to_string(),
        timestamp: 150,
    };

    let threads = JwzThreader::thread(vec![msg2, msg4, msg3, msg1]);
    assert_eq!(threads.len(), 2);

    let root = &threads[0];
    assert_eq!(root.message_id, "<root@example.com>");
    assert_eq!(root.children.len(), 1);
    assert_eq!(root.children[0].message_id, "<reply1@example.com>");
    assert_eq!(root.children[0].children.len(), 1);
    assert_eq!(
        root.children[0].children[0].message_id,
        "<reply2@example.com>"
    );
}
