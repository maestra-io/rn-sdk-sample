import UIKit
import UserNotifications
import UserNotificationsUI
import MaestraNotifications

class NotificationViewController: UIViewController, UNNotificationContentExtension {
    
  lazy var maestraService: MaestraNotificationContentProtocol = MaestraNotificationService()

  func didReceive(_ notification: UNNotification) {
    maestraService.didReceive(notification: notification, viewController: self, extensionContext: extensionContext)
  }

}
