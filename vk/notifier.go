package vk

import (
	"fmt"
	"log"
	"vk-event-notifier/config"

	"github.com/SevereCloud/vksdk/v3/api"
	"github.com/SevereCloud/vksdk/v3/api/params"
)

type Notifier struct {
	vk  *api.VK
	cfg *config.Config
}

func NewNotifier(cfg *config.Config) *Notifier {
	vk := api.NewVK(cfg.VKToken)

	return &Notifier{
		vk:  vk,
		cfg: cfg,
	}
}

// Send отправляет текстовое сообщение
func (n *Notifier) Send(message string) error {
	// Используем builder из params для формирования запроса [[2]]
	b := params.NewMessagesSendBuilder()
	b.PeerID(int(n.cfg.VKPeerID))
	b.Message(message)
	b.RandomID(0) // VK сам сгенерирует, если 0

	// Отправка от имени сообщества
	if n.cfg.VKGroupID > 0 {
		b.GroupID(int(n.cfg.VKGroupID))
	}

	resp, err := n.vk.MessagesSend(b.Params)
	if err != nil {
		return fmt.Errorf("ошибка VK API: %w", err)
	}

	if resp == 0 {
		return fmt.Errorf("сообщение не отправлено")
	}

	log.Printf("✅ Сообщение отправлено (ID: %d)", resp)
	return nil
}

// SendFormatted отправляет сообщение с заголовком
func (n *Notifier) SendFormatted(title, message string) error {
	fullMessage := fmt.Sprintf("🔔 *%s*\n\n%s", title, message)
	return n.Send(fullMessage)
}
