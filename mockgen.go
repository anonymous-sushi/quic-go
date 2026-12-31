//go:build gomock || generate

package quic

//go:generate sh -c "go tool mockgen -typed -build_flags=\"-tags=gomock\" -package quic -self_package github.com/anonymous-sushi/quicx -destination mock_send_conn_test.go github.com/anonymous-sushi/quicx SendConn"
type SendConn = sendConn

//go:generate sh -c "go tool mockgen -typed -package quic -self_package github.com/anonymous-sushi/quicx -mock_names Conn=MockRawConn -destination mock_raw_conn_test.go github.com/anonymous-sushi/quicx/internal/udp Conn"

//go:generate sh -c "go tool mockgen -typed -build_flags=\"-tags=gomock\" -package quic -self_package github.com/anonymous-sushi/quicx -destination mock_sender_test.go github.com/anonymous-sushi/quicx Sender"
type Sender = sender

//go:generate sh -c "go tool mockgen -typed -build_flags=\"-tags=gomock\" -package quic -self_package github.com/anonymous-sushi/quicx -destination mock_stream_sender_test.go github.com/anonymous-sushi/quicx StreamSender"
type StreamSender = streamSender

//go:generate sh -c "go tool mockgen -typed -build_flags=\"-tags=gomock\" -package quic -self_package github.com/anonymous-sushi/quicx -destination mock_stream_control_frame_getter_test.go github.com/anonymous-sushi/quicx StreamControlFrameGetter"
type StreamControlFrameGetter = streamControlFrameGetter

//go:generate sh -c "go tool mockgen -typed -build_flags=\"-tags=gomock\" -package quic -self_package github.com/anonymous-sushi/quicx -destination mock_stream_frame_getter_test.go github.com/anonymous-sushi/quicx StreamFrameGetter"
type StreamFrameGetter = streamFrameGetter

//go:generate sh -c "go tool mockgen -typed -build_flags=\"-tags=gomock\" -package quic -self_package github.com/anonymous-sushi/quicx -destination mock_frame_source_test.go github.com/anonymous-sushi/quicx FrameSource"
type FrameSource = frameSource

//go:generate sh -c "go tool mockgen -typed -build_flags=\"-tags=gomock\" -package quic -self_package github.com/anonymous-sushi/quicx -destination mock_ack_frame_source_test.go github.com/anonymous-sushi/quicx AckFrameSource"
type AckFrameSource = ackFrameSource

//go:generate sh -c "go tool mockgen -typed -build_flags=\"-tags=gomock\" -package quic -self_package github.com/anonymous-sushi/quicx -destination mock_sealing_manager_test.go github.com/anonymous-sushi/quicx SealingManager"
type SealingManager = sealingManager

//go:generate sh -c "go tool mockgen -typed -build_flags=\"-tags=gomock\" -package quic -self_package github.com/anonymous-sushi/quicx -destination mock_unpacker_test.go github.com/anonymous-sushi/quicx Unpacker"
type Unpacker = unpacker

//go:generate sh -c "go tool mockgen -typed -build_flags=\"-tags=gomock\" -package quic -self_package github.com/anonymous-sushi/quicx -destination mock_packer_test.go github.com/anonymous-sushi/quicx Packer"
type Packer = packer

//go:generate sh -c "go tool mockgen -typed -build_flags=\"-tags=gomock\" -package quic -self_package github.com/anonymous-sushi/quicx -destination mock_conn_runner_test.go github.com/anonymous-sushi/quicx ConnRunner"
type ConnRunner = connRunner

//go:generate sh -c "go tool mockgen -typed -build_flags=\"-tags=gomock\" -package quic -self_package github.com/anonymous-sushi/quicx -destination mock_packet_handler_test.go github.com/anonymous-sushi/quicx PacketHandler"
type PacketHandler = packetHandler
