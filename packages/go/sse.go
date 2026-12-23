package agentgateway

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strings"
)

const (
	defaultSSEMaxLineBytes  = 1_048_576
	defaultSSEMaxEventBytes = 4_194_304
)

type sseMessage struct {
	Event string
	Data  string
	ID    string
}

type sseParseOptions struct {
	MaxLineBytes  int
	MaxEventBytes int
}

func parseSSEStream(
	ctx context.Context,
	body io.Reader,
	opts sseParseOptions,
	onMessage func(sseMessage) error,
) error {
	maxLineBytes := opts.MaxLineBytes
	if maxLineBytes <= 0 {
		maxLineBytes = defaultSSEMaxLineBytes
	}
	maxEventBytes := opts.MaxEventBytes
	if maxEventBytes <= 0 {
		maxEventBytes = defaultSSEMaxEventBytes
	}

	reader := bufio.NewReaderSize(body, 64*1024)

	var (
		currentEvent      string
		currentID         string
		hasEvent          bool
		hasID             bool
		dataLines         []string
		currentEventBytes int
	)

	flush := func() error {
		if len(dataLines) == 0 && !hasEvent && !hasID {
			return nil
		}
		msg := sseMessage{
			Event: currentEvent,
			ID:    currentID,
			Data:  strings.Join(dataLines, "\n"),
		}
		currentEvent = ""
		currentID = ""
		hasEvent = false
		hasID = false
		dataLines = dataLines[:0]
		currentEventBytes = 0
		return onMessage(msg)
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, eof, tooLong, err := readBoundedLine(reader, maxLineBytes)
		if tooLong {
			return NewGatewayClientError(
				ErrorCodeUpstreamError,
				fmt.Sprintf("SSE line exceeded maximum allowed size (%d bytes)", maxLineBytes),
			)
		}
		if err != nil {
			return err
		}

		if line == "" {
			if err := flush(); err != nil {
				return err
			}
		} else if !strings.HasPrefix(line, ":") {
			field, fieldVal, hasColon := strings.Cut(line, ":")
			if hasColon && strings.HasPrefix(fieldVal, " ") {
				fieldVal = fieldVal[1:]
			}
			switch field {
			case "event":
				currentEvent = fieldVal
				hasEvent = true
			case "data":
				currentEventBytes += len(fieldVal)
				if currentEventBytes > maxEventBytes {
					return NewGatewayClientError(
						ErrorCodeUpstreamError,
						fmt.Sprintf("SSE event exceeded maximum allowed size (%d bytes)", maxEventBytes),
					)
				}
				dataLines = append(dataLines, fieldVal)
			case "id":
				currentID = fieldVal
				hasID = true
			}
		}

		if eof {
			return flush()
		}
	}
}
